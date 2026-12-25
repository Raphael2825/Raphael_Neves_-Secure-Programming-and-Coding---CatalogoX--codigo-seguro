import hashlib
import hmac
import math
import os
import sqlite3

from flask import Flask, jsonify, request


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

DATABASE = os.environ.get("CATALOGO_DB", "catalogox.db")
API_USER = os.environ.get("CATALOGO_API_USER")
API_PASSWORD_SCRYPT = os.environ.get("CATALOGO_API_PASSWORD_SCRYPT")


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def inicializar_banco():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS produtos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL,
                preco REAL NOT NULL
            )
        """)


def verificar_senha(senha):
    if not API_USER or not API_PASSWORD_SCRYPT:
        return False

    try:
        salt_hex, digest_hex = API_PASSWORD_SCRYPT.split("$", 1)
        salt = bytes.fromhex(salt_hex)
        esperado = bytes.fromhex(digest_hex)
        calculado = hashlib.scrypt(
            senha.encode("utf-8"),
            salt=salt,
            n=16384,
            r=8,
            p=1,
            dklen=len(esperado),
        )
        return hmac.compare_digest(calculado, esperado)
    except (ValueError, TypeError):
        return False


def autenticar():
    autorizacao = request.headers.get("Authorization")
    if not autorizacao:
        return False

    usuario, separador, senha = autorizacao.partition(":")
    if not separador:
        return False

    usuario_valido = hmac.compare_digest(usuario, API_USER or "")
    senha_valida = verificar_senha(senha)
    return usuario_valido and senha_valida


def validar_produto(data):
    if not isinstance(data, dict):
        return None, "O corpo da requisicao deve ser um objeto JSON"

    nome = data.get("nome")
    preco = data.get("preco")

    if not isinstance(nome, str) or not nome.strip() or len(nome) > 200:
        return None, "O nome deve ser uma string entre 1 e 200 caracteres"
    if isinstance(preco, bool) or not isinstance(preco, (int, float)):
        return None, "O preco deve ser um numero"
    if not math.isfinite(preco) or preco < 0:
        return None, "O preco deve ser um numero finito maior ou igual a zero"

    return {"nome": nome.strip(), "preco": float(preco)}, None


@app.route("/produtos", methods=["POST"])
def criar_produto():
    if not autenticar():
        return jsonify({"erro": "Acesso nao autorizado"}), 401

    produto, erro = validar_produto(request.get_json(silent=True))
    if erro:
        return jsonify({"erro": erro}), 400

    with get_db() as conn:
        cursor = conn.execute(
            "INSERT INTO produtos (nome, preco) VALUES (?, ?)",
            (produto["nome"], produto["preco"]),
        )
        produto_id = cursor.lastrowid

    return jsonify({
        "mensagem": "Produto cadastrado com sucesso",
        "id": produto_id,
    }), 201


@app.route("/produtos", methods=["GET"])
def listar_produtos():
    if not autenticar():
        return jsonify({"erro": "Acesso nao autorizado"}), 401

    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, nome, preco FROM produtos"
        ).fetchall()

    return jsonify([dict(row) for row in rows]), 200


@app.route("/produtos/<int:produto_id>", methods=["PUT"])
def atualizar_produto(produto_id):
    if not autenticar():
        return jsonify({"erro": "Acesso nao autorizado"}), 401

    produto, erro = validar_produto(request.get_json(silent=True))
    if erro:
        return jsonify({"erro": erro}), 400

    with get_db() as conn:
        cursor = conn.execute(
            "UPDATE produtos SET nome = ?, preco = ? WHERE id = ?",
            (produto["nome"], produto["preco"], produto_id),
        )

    if cursor.rowcount == 0:
        return jsonify({"erro": "Produto nao encontrado"}), 404

    return jsonify({"mensagem": "Produto atualizado com sucesso"}), 200


@app.route("/produtos/<int:produto_id>", methods=["DELETE"])
def remover_produto(produto_id):
    if not autenticar():
        return jsonify({"erro": "Acesso nao autorizado"}), 401

    with get_db() as conn:
        cursor = conn.execute(
            "DELETE FROM produtos WHERE id = ?",
            (produto_id,),
        )

    if cursor.rowcount == 0:
        return jsonify({"erro": "Produto nao encontrado"}), 404

    return jsonify({"mensagem": "Produto removido com sucesso"}), 200


if __name__ == "__main__":
    inicializar_banco()
    app.run(debug=False)
