import hashlib
import hmac
import os
import sqlite3
import tempfile
from pathlib import Path

DB_PATH = "usuarios.db"

# Parâmetros do scrypt (custo de CPU/memória contra força bruta)
_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 64}
# Sal falso usado quando o usuário não existe, para o tempo de resposta ser parecido
_SAL_FALSO = b"\x00" * 16


def _hash_senha(senha: str, sal: bytes) -> bytes:
    return hashlib.scrypt(senha.encode("utf-8"), salt=sal, **_SCRYPT)


def criar_usuario(usuario: str, senha: str) -> None:
    """Cadastra um usuário guardando apenas o hash da senha."""
    sal = os.urandom(16)
    senha_hash = _hash_senha(senha, sal)
    conn = sqlite3.connect(DB_PATH)
    try:
        with conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS usuarios ("
                "usuario TEXT PRIMARY KEY, sal BLOB NOT NULL, senha_hash BLOB NOT NULL)"
            )
            conn.execute(
                "INSERT INTO usuarios (usuario, sal, senha_hash) VALUES (?, ?, ?)",
                (usuario, sal, senha_hash),
            )
    finally:
        conn.close()


def fazer_login(usuario: str, senha: str) -> str:
    conn = sqlite3.connect(DB_PATH)
    try:
        # Query parametrizada: a entrada nunca é interpretada como SQL
        linha = conn.execute(
            "SELECT sal, senha_hash FROM usuarios WHERE usuario = ?",
            (usuario,),
        ).fetchone()
    finally:
        conn.close()

    if linha:
        sal, hash_salvo = linha
    else:
        sal, hash_salvo = _SAL_FALSO, b"\x00" * _SCRYPT["dklen"]

    hash_calculado = _hash_senha(senha, sal)

    # Comparação em tempo constante
    if linha and hmac.compare_digest(hash_calculado, hash_salvo):
        return "Login bem-sucedido!"
    return "Credenciais inválidas!"


# --- Laboratório 2: Path Traversal (CWE-22) ---


def ler_relatorio_vulneravel(pasta: Path, nome: str) -> str:
    """VULNERÁVEL DE PROPÓSITO: use apenas em laboratório."""
    # Falha: "../" no nome permite sair da pasta de relatórios
    return (pasta / nome).read_text(encoding="utf-8")


def ler_relatorio_seguro(pasta: Path, nome: str) -> str:
    base = pasta.resolve()
    # resolve() calcula o caminho real, já sem "../" e seguindo links
    caminho = (base / nome).resolve()
    if not caminho.is_relative_to(base) or not caminho.is_file():
        return "Relatório não encontrado!"
    return caminho.read_text(encoding="utf-8")


def demonstrar_path_traversal() -> None:
    """Compara as duas versões usando arquivos fictícios em uma pasta temporária."""
    with tempfile.TemporaryDirectory() as temp:
        pasta = Path(temp) / "relatorios"
        pasta.mkdir()
        (pasta / "vendas.txt").write_text("Relatório de vendas", encoding="utf-8")
        (Path(temp) / "segredo.txt").write_text("SEGREDO FICTÍCIO", encoding="utf-8")

        for nome in ("vendas.txt", "../segredo.txt"):
            print(f"Arquivo pedido: {nome}")
            print(f"  Vulnerável: {ler_relatorio_vulneravel(pasta, nome)}")
            print(f"  Seguro:     {ler_relatorio_seguro(pasta, nome)}")


if __name__ == "__main__":
    demonstrar_path_traversal()
