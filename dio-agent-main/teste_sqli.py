# Teste de SQL Injection: login vulnerável x app.py x app_seguro.py
# Rode de dentro da pasta dio-agent-main:  python teste_sqli.py
import os, sqlite3, sys, tempfile
from contextlib import closing
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent"))
import app, app_seguro

ENTRADAS = [
    ("admin' --", "qualquer"),
    ("' OR '1'='1' --", "qualquer"),
    ("admin", "' OR '1'='1"),
]

def login_vulneravel(db, usuario, senha):
    """VULNERÁVEL DE PROPÓSITO: só para comparação."""
    with closing(sqlite3.connect(db)) as conn:
        sql = f"SELECT * FROM usuarios WHERE usuario = '{usuario}' AND senha = '{senha}'"
        return "Login bem-sucedido!" if conn.execute(sql).fetchone() else "Credenciais inválidas!"

with tempfile.TemporaryDirectory() as temp:
    os.chdir(temp)  # os bancos ficam só na pasta temporária
    with closing(sqlite3.connect("vulneravel.db")) as c, c:
        c.execute("CREATE TABLE usuarios (usuario TEXT, senha TEXT)")
        c.execute("INSERT INTO usuarios VALUES ('admin', 'SenhaForte123')")
    app.DB_PATH = "app.db"
    app.criar_usuario("admin", "SenhaForte123")
    with closing(sqlite3.connect("seguro.db")) as c, c:
        c.execute("CREATE TABLE usuarios (usuario TEXT PRIMARY KEY, senha_salt BLOB NOT NULL, senha_hash BLOB NOT NULL)")
    app_seguro.criar_usuario("admin", "SenhaForte123", db_path="seguro.db")

    for usuario, senha in ENTRADAS:
        print(f"Usuário: {usuario!r}  Senha: {senha!r}")
        print(f"  Vulnerável:    {login_vulneravel('vulneravel.db', usuario, senha)}")
        print(f"  app.py:        {app.fazer_login(usuario, senha)}")
        print(f"  app_seguro.py: {app_seguro.fazer_login(usuario, senha, db_path='seguro.db')}")
    print("Controle (senha certa):")
    print(f"  app.py:        {app.fazer_login('admin', 'SenhaForte123')}")
    print(f"  app_seguro.py: {app_seguro.fazer_login('admin', 'SenhaForte123', db_path='seguro.db')}")
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
