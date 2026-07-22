from flask import render_template, request, redirect, url_for, flash, jsonify
from sympy import content
from werkzeug.utils import secure_filename
import os

from ..extensions import db
from ..model import Policy
from ..utils.text_extractor import extract_text_from_file
from ..services.chroma_client import get_chroma_client

from datetime import datetime
import mimetypes

from ..utils.text_chunker import get_embedding_chunks, get_h_questions, nat_lang_to_es, split_into_word_chunks
from ..services.embeddings import embed

USE_HYDE = os.getenv("USE_HYDE", "false").lower() == "true"         # Flag para decidir uso de pergunta hipotetica no embed dos chunks
USE_SIGN = os.getenv("USE_NL", "false").lower() == "true"             # Flag para decidir se se extrai a assinatura de politicas

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

def list_policies():
    """Retorna todas as políticas armazenadas."""
    return render_template('pages/policies.html', policies=Policy.query.order_by(Policy.name).all(), items={'documents': [], 'ids': [], 'metadatas': {'es_query': [], 'reasoning': []}})

def add_policy(name: str, content: str, base_meta: dict | None = None):
    """
    Adiciona uma política à Chroma (em chunks) e à BD.
    - Chroma: múltiplos documentos (1 por chunk) com embeddings e metadados.
    - BD: guarda o texto completo como já fazias.
    """
    chroma = get_chroma_client()
    if chroma is None:
        print("[ERROR] ChromaDB no disponible. No se puede agregar política.")
        return False
    
    col = chroma.get_or_create_collection("policies")

    # 1) Chunking
    chunks = split_into_word_chunks(content, chunk_words=800, overlap=80)
    total = len(chunks) if chunks else 1
    if not chunks:
        chunks = [content]

    # Extrai perguntas hipoteticas relativas aos chunks caso a flag seja True
    h_questions = get_h_questions(chunks) if USE_HYDE else []

    # Extrai assinaturas de queries e os respetivos reasonings caso a flag seja True
    signatures_reasons = [nat_lang_to_es(c) for c in chunks] if USE_SIGN else None
    chunk_es_queries, chunk_reasonings = zip(*signatures_reasons) if signatures_reasons else ([], [])

    # 2) Embeddings (um por chunk)
    # embeddings = embed(chunks)

    # Usa o nome dado a politica, o nome ddo ficheiro, o chunk e a pergunta hip. (caso haja), no embedding
    embeddings = embed(get_embedding_chunks(name, base_meta.get("filename", "unknown") if base_meta else "unknown", chunks, h_questions))    

    # 3) IDs estáveis por chunk (evita conflitos)
    ids = [f"{name}::chunk-{i:04d}" for i in range(total)]

    # 4) Metadados por chunk
    base_meta = base_meta or {}
    metadatas = []
    for i in range(total):
        md = {
            "name": name,
            "chunk_index": i,
            "total_chunks": total,
            "ingested_at": datetime.utcnow().isoformat() + "Z",
            "es_query": chunk_es_queries[i] if i < len(chunk_es_queries) else "",
            "reasoning": chunk_reasonings[i] if i < len(chunk_reasonings) else "",
        }
        md.update(base_meta)
        metadatas.append(md)

    col.add(ids=ids, documents=chunks, metadatas=metadatas, embeddings=embeddings)
    print("[INFO] [Chroma] Policy chunks added")

    # 6) BD (mantém igual – texto completo)
    policy = Policy(name=name, content=content)  # type: ignore
    db.session.add(policy)
    db.session.commit()

    return ids


def save_signatures():
    if request.method == 'POST':
        data = request.get_json()
        if not data or 'accepted' not in data or 'rejected' not in data:
            return jsonify({'error': 'Invalid or missing data'}), 400

        accepted = data['accepted']
        rejected = data['rejected']

        chroma = get_chroma_client()
        if chroma:
            col = chroma.get_or_create_collection("policies")
            for chunk_id in rejected:
                try:
                    col.update(
                        ids=[chunk_id],
                        metadatas=[{"es_query": "", "reasoning": ""}]
                    )
                except Exception as e:
                    print(f"[ERROR] [save_signatures] Failed to clear metadata for {chunk_id}: {e}")

        return jsonify({'accepted': accepted}), 200


def review_extracted_signs(ids: list[str]):
    """ Prepara o HTML para rever as assinaturas (queries ES dos eventos que não respeitam a politica correspondente) extraídas automáticamente pelo LLM.
    Também prepara as razões (reasoning) para cada query. """

    chroma = get_chroma_client()
    if not chroma:
        return redirect(url_for('policy.list_policies'))
    col = chroma.get_or_create_collection("policies")
    res = col.get(ids=ids, include=["documents", "metadatas"])

    # Filtra as entradas sem es_query (queries vazias)
    filtered_indexes = [
        i for i, md in enumerate(res.get('metadatas', []))
        if md.get('es_query', '') != ""
    ]

    # Se nao ha nenhuma assinatura extraida, voltar para a lista de politicas
    if len(filtered_indexes) == 0:
        return redirect(url_for('policy.list_policies'))

    # Reconstrói o dicionário com os itens filtrados
    items = {
        'documents': [res['documents'][i] for i in filtered_indexes],
        'ids': [res['ids'][i] for i in filtered_indexes],
        'metadatas': {
            'es_query': [res['metadatas'][i].get('es_query', '') for i in filtered_indexes],
            'reasoning': [res['metadatas'][i].get('reasoning', '') for i in filtered_indexes]
        }
    }

    return render_template('pages/policies.html', items=items)

def policy_new():
    if request.method == 'POST':
        file = request.files.get('file')
        name = request.form.get('name')
        raw_text = request.form.get('content', '').strip()

        if not name:
            flash("O nome da política é obrigatório.", 'Erro')
            return redirect(request.url)

        content = ""
        base_meta = {}

        if file and file.filename:
            filename = secure_filename(file.filename)
            filepath = os.path.join(UPLOAD_FOLDER, filename)
            file.save(filepath)
            content = extract_text_from_file(filepath) or ""
            if not content.strip():
                flash("O ficheiro não contém texto extraível.", "Erro")
                return redirect(request.url)
            stat = os.stat(filepath)
            base_meta = {
                "filename": filename,
                "file_ext": os.path.splitext(filename)[1].lower(),
                "filesize": stat.st_size,
                "file_mtime": datetime.utcfromtimestamp(stat.st_mtime).isoformat() + "Z",
                "mimetype": mimetypes.guess_type(filename)[0] or "application/octet-stream",
            }
        elif raw_text:
            content = raw_text
            base_meta = {
                "filename": f"{name}.txt",
                "source": "manual_entry",
                "created_at": datetime.utcnow().isoformat() + "Z"
            }
        else:
            flash("Selecione um ficheiro ou escreva o texto da política.", 'Erro')
            return redirect(request.url)

        try:
            content = " ".join(content.split())
            delete_policy(name)
            added_ids = add_policy(name=name, content=content, base_meta=base_meta)

            from app.utils.others import log_user_action
            log_user_action('create_policy', '/policies')

            flash('Política criada com sucesso.', 'Sucesso')
            return review_extracted_signs(added_ids)

        except Exception as e:
            import traceback
            print(f"Erro ao processar política: {type(e).__name__}: {e}")
            traceback.print_exc()
            flash(f"Erro ao processar política: {e}", 'Erro')
            return redirect(request.url)

    return render_template('pages/policy_form.html')


def policy_edit(policy_id: int):
    policy = Policy.query.get_or_404(policy_id)
    old_name = policy.name

    if request.method == 'POST':
        new_name = request.form.get('name')
        file = request.files.get('file')
        raw_text = request.form.get('content', '').strip()

        try:
            content = ""
            base_meta = {}
            if file and file.filename:
                filename = secure_filename(file.filename)
                filepath = os.path.join(UPLOAD_FOLDER, filename)
                file.save(filepath)
                content = extract_text_from_file(filepath) or ""
                if not content.strip():
                    flash("O ficheiro não contém texto extraível.", "Erro")
                    return redirect(request.url)
                stat = os.stat(filepath)
                base_meta = {
                    "filename": filename,
                    "file_ext": os.path.splitext(filename)[1].lower(),
                    "filesize": stat.st_size,
                    "file_mtime": datetime.utcfromtimestamp(stat.st_mtime).isoformat() + "Z",
                    "mimetype": mimetypes.guess_type(filename)[0] or "application/octet-stream",
                }
            elif raw_text:
                content = raw_text
                base_meta = {"filename": f"{new_name}.txt", "source": "manual_entry"}
            else:
                content = policy.content

            delete_policy(old_name)
            add_policy(name=new_name, content=content, base_meta=base_meta)
            
            from app.utils.others import log_user_action
            log_user_action('update_policy', f'/policies/{policy_id}')

            flash('Política atualizada com sucesso.', 'Sucesso')
            return redirect(url_for('policy.list_policies'))
        except Exception as e:
            flash(f"Erro ao atualizar política: {e}", 'Erro')
            return redirect(request.url)

    return render_template('pages/policy_form.html', policy=policy)

def delete_policy(name: str) -> int:
    """Remove todos os chunks da política no Chroma e a entrada na BD. Devolve nº de chunks apagados."""
    chroma = get_chroma_client()
    if chroma is None:
        print("[ERROR] ChromaDB não disponível para eliminar política.")
        policy = Policy.query.filter_by(name=name).first()
        if policy:
            db.session.delete(policy)
            db.session.commit()
        return 0

    col = chroma.get_or_create_collection("policies")
    print(f"[INFO] [Chroma] Deleting policy '{name}' (by metadata)")

    deleted_count = 0
    try:
        # Pede só metadados para não puxar embeddings/documentos pesados; 'ids' vem sempre no resultado
        res = col.get(where={"name": name}, include=["metadatas"])
        ids = (res.get("ids") or [])
        deleted_count = len(ids)
    except Exception as e:
        print(f"[WARN] [Chroma] Não foi possível contar chunks antes de apagar: {e}")

    try:
        col.delete(where={"name": name})
        print(f"[INFO] [Chroma] Policy deleted from ChromaDB ({deleted_count} chunks).")
    except Exception as e:
        print(f"[ERROR] [Chroma] Erro ao apagar na Chroma: {e}")

    # Apaga da BD
    policy = Policy.query.filter_by(name=name).first()
    if policy:
        db.session.delete(policy)
        db.session.commit()

    return deleted_count

def policy_delete(policy_id: int):
    policy = Policy.query.get_or_404(policy_id)
    try:
        n = delete_policy(policy.name)
        unidade = "chunk" if n == 1 else "chunks"
        flash(f'Política removida. {n} {unidade} apagado(s) na Chroma.', 'Sucesso')
    except Exception as e:
        flash(f"Erro ao apagar política: {e}", 'Erro')
    return redirect(url_for('policy.list_policies'))

def upload_policy():
    if request.content_type.startswith('multipart/form-data'):
        file = request.files.get('file')
        name = request.form.get('name')
        print(f"[DEBUG] [Chroma] Uploading policy: name={name}, file={file}")

        if not file or not name or file.filename is None:
            flash('Nome e ficheiro são obrigatórios', 'Erro')
            return jsonify({'error': 'Nome e ficheiro são obrigatórios'}), 400

        filename = secure_filename(file.filename)
        filepath = os.path.join(UPLOAD_FOLDER, filename)
        file.save(filepath)

        try:
            content = extract_text_from_file(filepath)

            if not content or not content.strip():
                flash('O ficheiro não contém texto extraível.', 'Erro')
                return jsonify({'error': 'O ficheiro não contém texto extraível.'}), 400

            stat = os.stat(filepath)
            base_meta = {
                "filename": filename,
                "file_ext": os.path.splitext(filename)[1].lower(),
                "filesize": stat.st_size,
                "file_mtime": datetime.utcfromtimestamp(stat.st_mtime).isoformat() + "Z",
                "mimetype": mimetypes.guess_type(filename)[0] or "application/octet-stream",
            }

            delete_policy(name)
            add_policy(name=name, content=content, base_meta=base_meta)
            flash('Política carregada com sucesso (ficheiro)', 'Sucesso')
            return jsonify({'result': 'Policy uploaded successfully via file'}), 201
        except Exception as e:
            flash(f'Erro ao processar ficheiro: {e}', 'Erro')
            return jsonify({'error': f'Failed to process file: {e}'}), 500
    else:
        policy_data = request.get_json()
        if not policy_data:
            flash('JSON inválido ou em falta', 'Erro')
            return jsonify({'error': 'Invalid or missing JSON in request'}), 400

        name = policy_data.get('name')
        content = policy_data.get('content')

        try:
            if not content or not str(content).strip():
                flash('Conteúdo vazio.', 'Erro')
                return jsonify({'error': 'Conteúdo vazio.'}), 400

            delete_policy(name)
            add_policy(name=name, content=content)
            flash('Política carregada com sucesso', 'Sucesso')
            return jsonify({'result': 'Policy uploaded successfully'}), 201
        except Exception as e:
            flash(f'Erro ao carregar política: {e}', 'Erro')
            return jsonify({'error': f'Failed to upload policy: {e}'}), 500
