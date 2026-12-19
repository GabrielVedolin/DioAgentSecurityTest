"""
Login seguro com SQLite.

Correções em relação à versão original:
  1. Consulta parametrizada (placeholders "?") -> elimina SQL Injection (CWE-89).
  2. Senha nunca é comparada em texto puro: o banco guarda salt + hash
     PBKDF2-HMAC-SHA256 (CWE-256 / CWE-916).
  3. Comparação em tempo constante (hmac.compare_digest) -> evita timing attack.
  4. Mesma mensagem e mesmo custo de CPU para "usuário inexistente" e
     "senha errada" -> evita enumeração de usuários.
  5. Validação de entrada, conexão fechada sempre (try/finally via contexto),
     e nenhum detalhe de erro do banco vazado ao usuário.

Esquema esperado:
  CREATE TABLE usuarios (
      usuario     TEXT PRIMARY KEY,
      senha_salt  BLOB NOT NULL,
      senha_hash  BLOB NOT NULL
  );
"""

import hashlib
import hmac
import logging
import os
import sqlite3
from contextlib import closing

DB_PATH = "usuarios.db"
PBKDF2_ITERACOES = 600_000          # recomendação OWASP (2023+) para PBKDF2-SHA256
TAMANHO_SALT = 16
MAX_USUARIO = 64
MAX_SENHA = 256

MSG_OK = "Login bem-sucedido!"
MSG_FALHA = "Credenciais inválidas!"

log = logging.getLogger(__name__)

# Hash "falso" usado quando o usuário não existe, para manter o tempo de resposta igual.
_SALT_FALSO = os.urandom(TAMANHO_SALT)
_HASH_FALSO = hashlib.pbkdf2_hmac("sha256", b"senha-falsa", _SALT_FALSO, PBKDF2_ITERACOES)


def _hash_senha(senha: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", senha.encode("utf-8"), salt, PBKDF2_ITERACOES)


def criar_usuario(usuario: str, senha: str, db_path: str = DB_PATH) -> None:
    """Cadastra um usuário guardando apenas salt + hash da senha."""
    salt = os.urandom(TAMANHO_SALT)
    with closing(sqlite3.connect(db_path)) as conn, conn:
        conn.execute(
            "INSERT INTO usuarios (usuario, senha_salt, senha_hash) VALUES (?, ?, ?)",
            (usuario, salt, _hash_senha(senha, salt)),
        )


def fazer_login(usuario: str, senha: str, db_path: str = DB_PATH) -> str:
    # Validação básica de entrada (defesa em profundidade, não substitui a parametrização)
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return MSG_FALHA
    if not (0 < len(usuario) <= MAX_USUARIO) or not (0 < len(senha) <= MAX_SENHA):
        return MSG_FALHA

    try:
        with closing(sqlite3.connect(db_path)) as conn:
            # Consulta parametrizada: o valor de "usuario" é tratado como DADO, nunca como SQL.
            linha = conn.execute(
                "SELECT senha_salt, senha_hash FROM usuarios WHERE usuario = ?",
                (usuario,),
            ).fetchone()
    except sqlite3.Error:
        log.exception("Erro ao consultar o banco de usuários")
        return MSG_FALHA  # não vaza detalhes internos

    if linha is None:
        # Gasta o mesmo tempo de um login real para não revelar se o usuário existe
        hmac.compare_digest(_hash_senha(senha, _SALT_FALSO), _HASH_FALSO)
        return MSG_FALHA

    salt, hash_guardado = linha
    if hmac.compare_digest(_hash_senha(senha, salt), hash_guardado):
        return MSG_OK
    return MSG_FALHA
