import os
import chromadb


# Lazy initialization - Chroma se conectará solo cuando sea necesario
chroma = None
_chroma_initialized = False
_chroma_error = None

def get_chroma_client():
    """
    Obtiene el cliente de Chroma. Si no está disponible, retorna None.
    Esta función es lazy - intenta conectarse solo cuando se llama, no en la importación.
    """
    global chroma, _chroma_initialized, _chroma_error
    
    if _chroma_initialized:
        if chroma is None and _chroma_error:
            print(f"[WARNING] ChromaDB still unavailable: {_chroma_error}")
        return chroma
    
    try:
        print("[INFO] Intentando conectar a ChromaDB...")
        chroma = chromadb.HttpClient(
            host=os.environ.get("CHROMA_HOST", "localhost"),
            port=int(os.environ.get("CHROMA_PORT", "8000")),
        )
        
        if chroma.heartbeat():
            print("[INFO] ChromaDB is connected and operational.")
            _chroma_initialized = True
            return chroma
        else:
            raise Exception("ChromaDB heartbeat failed")
            
    except Exception as e:
        _chroma_error = str(e)
        print(f"[WARNING] ChromaDB is not reachable: {e}")
        print("[WARNING] Continuando sin ChromaDB. Algunas funcionalidades pueden estar limitadas.")
        _chroma_initialized = True
        chroma = None
        return None



