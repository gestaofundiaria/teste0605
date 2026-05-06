import hashlib
import hmac
import os
import sqlite3
from datetime import timedelta
from time import time
from collections import defaultdict

from flask import Flask, abort, jsonify, request, send_from_directory, session
from werkzeug.middleware.proxy_fix import ProxyFix

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# Carregar variáveis locais de ambiente em desenvolvimento apenas.
if not (os.environ.get('RENDER') or os.environ.get('RENDER_EXTERNAL_URL')):
    try:
        from dotenv import load_dotenv
        load_dotenv(os.path.join(BASE_DIR, '.env'))
    except ImportError:
        pass

DATA_DIR = os.environ.get('DATA_DIR', os.path.join(BASE_DIR, 'data'))
DB_PATH = os.path.join(DATA_DIR, 'users.db')

ITERACOES_HASH = 600_000
ARQUIVOS_PROTEGIDOS = {'teste.geojson', 'arq.qgz', 'teste.qmd'}
PAGINAS_PRINCIPAIS = ('index.html', 'gestores.html')
SAFE_EXTENSIONS = {
    '.html', '.css', '.js', '.json', '.geojson',
    '.png', '.jpg', '.jpeg', '.svg', '.ico',
    '.woff2', '.woff', '.ttf', '.eot', '.map'
}
UNSAFE_EXTENSIONS = {'.db', '.sqlite', '.py', '.git', '.yaml', '.yml', '.ini', '.env', '.md'}

# Rate Limiting - Proteção contra brute force
LOGIN_MAX_TENTATIVAS = 5
LOGIN_TEMPO_BLOQUEIO_SEGUNDOS = 300  # 5 minutos
tentativas_por_chave = {}

# Garantir que o diretório exista
os.makedirs(DATA_DIR, exist_ok=True)


def init_db():
    if os.path.exists(DB_PATH):
        return

    conn = sqlite3.connect(DB_PATH, timeout=10)
    try:
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                login TEXT NOT NULL UNIQUE,
                salt TEXT NOT NULL,
                hash TEXT NOT NULL,
                email TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn.commit()
    finally:
        conn.close()


def obter_registro_usuario(usuario):
    conn = sqlite3.connect(DB_PATH, timeout=10)
    try:
        cursor = conn.cursor()
        cursor.execute('SELECT login, salt, hash FROM users WHERE login = ?', (normalizar_usuario(usuario),))
        row = cursor.fetchone()
        if not row:
            return None
        return {'login': row[0], 'salt': row[1], 'hash': row[2]}
    finally:
        conn.close()


init_db()

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# Detectar ambiente de produção (Render)
EM_PRODUCAO = bool(os.environ.get('RENDER') or os.environ.get('RENDER_EXTERNAL_URL'))
_cookie_secure_padrao = '1' if EM_PRODUCAO else '0'
secret_key = os.environ.get('GESTORES_SECRET_KEY')

if EM_PRODUCAO and not secret_key:
    raise RuntimeError('GESTORES_SECRET_KEY deve ser definido em produção.')

app.config.update(
    SECRET_KEY=secret_key or os.urandom(32).hex(),
    SESSION_COOKIE_NAME='gestao_fundiaria_session',
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('GESTORES_COOKIE_SECURE', _cookie_secure_padrao).strip().lower() in {'1', 'true', 'yes', 'on'},
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_REFRESH_EACH_REQUEST=True,
    DEBUG=False,
    TESTING=False,
    ENV='production',
)

if EM_PRODUCAO:
    app.config['SESSION_COOKIE_DOMAIN'] = None  # Usar domain padrão em produção


# Error Handlers - Segurança em Produção
@app.errorhandler(404)
def nao_encontrado(e):
    return jsonify({'error': 'Recurso não encontrado'}), 404


@app.errorhandler(403)
def acesso_negado(e):
    return jsonify({'error': 'Acesso negado'}), 403


@app.errorhandler(500)
def erro_servidor(e):
    return jsonify({'error': 'Erro interno do servidor'}), 500


@app.errorhandler(Exception)
def erro_generico(e):
    if EM_PRODUCAO:
        return jsonify({'error': 'Erro ao processar requisição'}), 500
    else:
        return jsonify({'error': str(e)}), 500


def normalizar_usuario(usuario):
    return str(usuario or '').strip().lower()


def obter_chave_cliente(usuario):
    forwarded = request.headers.get('X-Forwarded-For', '')
    ip = forwarded.split(',')[0].strip() or request.remote_addr or 'local'
    return f'{ip}:{normalizar_usuario(usuario)}'


def gerar_hash_credencial(usuario, senha, salt):
    conteudo = str(senha or '').encode('utf-8')
    return hashlib.pbkdf2_hmac('sha256', conteudo, salt.encode('utf-8'), ITERACOES_HASH).hex()


def credencial_valida(usuario, senha):
    registro = obter_registro_usuario(usuario)
    if not registro:
        return False

    hash_calculado = gerar_hash_credencial(usuario, senha, registro['salt'])
    return hmac.compare_digest(hash_calculado, registro['hash'])


def obter_chave_rate_limit(usuario):
    """Gera chave única para rate limiting baseada em IP + usuário."""
    forwarded = request.headers.get('X-Forwarded-For', '')
    ip = forwarded.split(',')[0].strip() or request.remote_addr or 'local'
    return f'{ip}:{normalizar_usuario(usuario)}'


def limpar_bloqueios_expirados():
    """Remove bloqueios que expiraram."""
    agora = time()
    chaves_expiradas = [
        chave for chave, dados in tentativas_por_chave.items()
        if dados.get('bloqueado_ate', 0) < agora
    ]
    for chave in chaves_expiradas:
        tentativas_por_chave.pop(chave, None)


def verificar_rate_limit(chave):
    """Verifica se a chave está bloqueada por rate limiting."""
    limpar_bloqueios_expirados()
    dados = tentativas_por_chave.get(chave, {})
    bloqueado_ate = dados.get('bloqueado_ate', 0)
    return time() < bloqueado_ate


def registrar_tentativa_falha(chave):
    """Registra uma tentativa de login falhada e bloqueia se necessário."""
    limpar_bloqueios_expirados()
    
    dados = tentativas_por_chave.setdefault(chave, {'tentativas': 0, 'bloqueado_ate': 0})
    dados['tentativas'] = int(dados.get('tentativas', 0)) + 1
    
    if dados['tentativas'] >= LOGIN_MAX_TENTATIVAS:
        dados['bloqueado_ate'] = time() + LOGIN_TEMPO_BLOQUEIO_SEGUNDOS
        tentativas_por_chave[chave] = dados
        return {
            'bloqueado': True,
            'mensagem': f'Muitas tentativas. Tente novamente em {LOGIN_TEMPO_BLOQUEIO_SEGUNDOS} segundos.',
            'tempo_espera': LOGIN_TEMPO_BLOQUEIO_SEGUNDOS
        }
    
    tentativas_restantes = LOGIN_MAX_TENTATIVAS - dados['tentativas']
    return {
        'bloqueado': False,
        'mensagem': f'Tentativa {dados["tentativas"]} de {LOGIN_MAX_TENTATIVAS}',
        'tentativas_restantes': tentativas_restantes
    }


def resetar_tentativas(chave):
    """Reseta tentativas após login bem-sucedido."""
    tentativas_por_chave.pop(chave, None)


def validar_token_csrf():
    """Valida token CSRF do formulário ou header."""
    token_esperado = session.get('csrf_token')
    if not token_esperado:
        return False
    
    token_recebido = (
        request.form.get('csrf_token') or
        request.headers.get('X-CSRF-Token') or
        request.get_json(silent=True, force=True).get('csrf_token', '')
    )
    
    if not token_recebido:
        return False
    
    # Comparação segura contra timing attacks
    import hmac as hmac_mod
    return hmac_mod.compare_digest(token_esperado, token_recebido)



@app.after_request
def aplicar_cabecalhos_sem_cache(response):
    caminho = os.path.basename(request.path or '')
    if request.path.startswith('/api/') or caminho in ARQUIVOS_PROTEGIDOS:
        response.headers['Cache-Control'] = 'no-store'
    
    # Headers de segurança HTTP
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains' if EM_PRODUCAO else ''
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    
    return response


def obter_pagina_principal():
    for nome_arquivo in PAGINAS_PRINCIPAIS:
        if os.path.isfile(os.path.join(BASE_DIR, nome_arquivo)):
            return nome_arquivo
    abort(404)


@app.get('/')
def raiz():
    return send_from_directory(BASE_DIR, obter_pagina_principal())


@app.get('/api/session')
def api_session():
    usuario = session.get('usuario')
    # Gerar ou recuperar CSRF token para a sessão
    if 'csrf_token' not in session:
        from secrets import token_hex
        session['csrf_token'] = token_hex(32)
    
    return jsonify({
        'authenticated': bool(usuario),
        'usuario': usuario,
        'csrf_token': session.get('csrf_token'),
    })


@app.post('/api/login')
def api_login():
    dados = request.get_json(silent=True) or request.form.to_dict() or {}
    usuario = normalizar_usuario(dados.get('usuario'))
    senha = str(dados.get('senha') or '')
    chave_rate_limit = obter_chave_rate_limit(usuario)

    if not usuario or not senha:
        return jsonify({
            'authenticated': False,
            'message': 'Informe usuário e senha.',
        }), 400

    # Verificar rate limiting
    if verificar_rate_limit(chave_rate_limit):
        return jsonify({
            'authenticated': False,
            'message': 'Muitas tentativas. Aguarde alguns momentos.',
        }), 429  # Too Many Requests

    # Validar credencial
    if not credencial_valida(usuario, senha):
        resultado_falha = registrar_tentativa_falha(chave_rate_limit)
        if resultado_falha['bloqueado']:
            return jsonify({
                'authenticated': False,
                'message': resultado_falha['mensagem'],
            }), 429
        else:
            return jsonify({
                'authenticated': False,
                'message': 'Usuário ou senha incorretos.',
            }), 401

    # Login bem-sucedido
    resetar_tentativas(chave_rate_limit)
    session.clear()
    session.permanent = True
    session['usuario'] = usuario

    return jsonify({
        'authenticated': True,
        'usuario': usuario,
        'message': 'Acesso autorizado. Carregando mapa...',
    })


@app.post('/api/logout')
def api_logout():
    session.clear()
    return jsonify({
        'authenticated': False,
        'message': 'Sessão encerrada.',
    })


@app.route('/<path:filename>')
def servir_arquivo(filename):
    caminho_normalizado = os.path.normpath(filename).replace('\\', '/')
    if caminho_normalizado.startswith('../') or os.path.isabs(filename):
        abort(404)

    nome_base = os.path.basename(caminho_normalizado)
    _, ext = os.path.splitext(nome_base)
    ext = ext.lower()

    if ext in UNSAFE_EXTENSIONS or nome_base.startswith('.'):
        abort(404)

    if nome_base in PAGINAS_PRINCIPAIS:
        return send_from_directory(BASE_DIR, obter_pagina_principal())

    if nome_base in ARQUIVOS_PROTEGIDOS:
        if not session.get('usuario'):
            return jsonify({
                'authenticated': False,
                'message': 'Faça login para acessar este recurso.',
            }), 401
    elif ext not in SAFE_EXTENSIONS:
        abort(404)

    caminho_completo = os.path.join(BASE_DIR, caminho_normalizado)
    if not os.path.isfile(caminho_completo):
        abort(404)

    return send_from_directory(BASE_DIR, caminho_normalizado)


if __name__ == '__main__':
    host = os.environ.get('HOST', '127.0.0.1')
    port = int(os.environ.get('PORT', '5000'))
    app.run(host=host, port=port, debug=False)
