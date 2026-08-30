const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());
app.use(cors());
app.use(express.static(path.join(__dirname)));

const SECRET_KEY = 'sua_chave_secreta_aqui';
const db = new sqlite3.Database('./estoque.db');

db.serialize(async () => {
  db.run(`CREATE TABLE IF NOT EXISTS empresas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nome TEXT NOT NULL,
    ativo INTEGER DEFAULT 1
  )`);

  db.run(`ALTER TABLE empresas ADD COLUMN ativo INTEGER DEFAULT 1`, () => {});

  db.run(`CREATE TABLE IF NOT EXISTS usuarios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nome TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    senha TEXT NOT NULL,
    empresa_id INTEGER,
    is_super_admin INTEGER DEFAULT 0,
    FOREIGN KEY(empresa_id) REFERENCES empresas(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS produtos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nome TEXT NOT NULL,
    quantidade INTEGER NOT NULL,
    preco REAL NOT NULL,
    estoque_minimo INTEGER NOT NULL,
    empresa_id INTEGER NOT NULL,
    FOREIGN KEY(empresa_id) REFERENCES empresas(id)
  )`);

  const senhaSuperAdmin = await bcrypt.hash('admin123', 10);
  db.run(`
    INSERT OR IGNORE INTO usuarios (id, nome, email, senha, empresa_id, is_super_admin)
    VALUES (1, 'Dono do Sistema', 'admin@sistema.com', ?, NULL, 1)
  `, [senhaSuperAdmin]);
});

// Middleware de Autenticação Comum
function autenticarToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.status(401).json({ error: 'Acesso negado' });

  jwt.verify(token, SECRET_KEY, (err, usuario) => {
    if (err) return res.status(403).json({ error: 'Token inválido' });
    req.usuario = usuario;
    next();
  });
}

// Middleware de Verificação de Escrita (Bloqueia alterações se a empresa estiver inativa)
function verificarEmpresaAtivaParaEscrita(req, res, next) {
  if (req.usuario.is_super_admin) return next();

  db.get('SELECT ativo FROM empresas WHERE id = ?', [req.usuario.empresa_id], (err, empresa) => {
    if (err || !empresa) return res.status(500).json({ error: 'Erro ao verificar status da empresa' });
    if (empresa.ativo === 0) {
      return res.status(403).json({ error: 'Sua empresa está bloqueada para alterações. Apenas visualização é permitida.' });
    }
    next();
  });
}

function apenasSuperAdmin(req, res, next) {
  if (!req.usuario.is_super_admin) {
    return res.status(403).json({ error: 'Acesso restrito ao Administrador do Sistema' });
  }
  next();
}

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// Cadastro de Empresa
app.post('/auth/register', async (req, res) => {
  const { nome_empresa, nome_usuario, email, senha } = req.body;
  if (!nome_empresa || !nome_usuario || !email || !senha) {
    return res.status(400).json({ error: 'Preencha todos os campos' });
  }

  const senhaHash = await bcrypt.hash(senha, 10);

  db.run('INSERT INTO empresas (nome, ativo) VALUES (?, 1)', [nome_empresa], function(err) {
    if (err) return res.status(500).json({ error: err.message });
    const empresa_id = this.lastID;

    db.run(
      'INSERT INTO usuarios (nome, email, senha, empresa_id, is_super_admin) VALUES (?, ?, ?, ?, 0)',
      [nome_usuario, email, senhaHash, empresa_id],
      function(errUser) {
        if (errUser) return res.status(400).json({ error: 'E-mail já cadastrado' });
        res.json({ message: 'Empresa cadastrada com sucesso!' });
      }
    );
  });
});

// Login (Permite login mesmo se estiver bloqueada)
app.post('/auth/login', (req, res) => {
  const { email, senha } = req.body;

  db.get('SELECT usuarios.*, empresas.ativo as empresa_ativa FROM usuarios LEFT JOIN empresas ON empresas.id = usuarios.empresa_id WHERE email = ?', [email], async (err, usuario) => {
    if (err || !usuario) return res.status(400).json({ error: 'Usuário não encontrado' });

    const senhaValida = await bcrypt.compare(senha, usuario.senha);
    if (!senhaValida) return res.status(400).json({ error: 'Senha incorreta' });

    const token = jwt.sign(
      { id: usuario.id, nome: usuario.nome, empresa_id: usuario.empresa_id, is_super_admin: usuario.is_super_admin },
      SECRET_KEY
    );

    res.json({ 
      token, 
      nome: usuario.nome, 
      is_super_admin: usuario.is_super_admin,
      empresa_ativa: usuario.empresa_ativa !== undefined ? usuario.empresa_ativa : 1
    });
  });
});

// Rota de Empresas (Super Admin)
app.get('/admin/empresas', autenticarToken, apenasSuperAdmin, (req, res) => {
  const sql = `
    SELECT e.id, e.nome, e.ativo, COUNT(p.id) as total_produtos 
    FROM empresas e 
    LEFT JOIN produtos p ON p.empresa_id = e.id 
    GROUP BY e.id
  `;
  db.all(sql, [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

// Alterar Status da Empresa
app.put('/admin/empresas/:id/status', autenticarToken, apenasSuperAdmin, (req, res) => {
  const { id } = req.params;
  const { ativo } = req.body;

  db.run('UPDATE empresas SET ativo = ? WHERE id = ?', [ativo, id], function(err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ message: `Empresa ${ativo === 1 ? 'ativada' : 'bloqueada'} com sucesso.` });
  });
});

// Listar Produtos (Permitido para leitura)
app.get('/produtos', autenticarToken, (req, res) => {
  let sql = 'SELECT * FROM produtos WHERE empresa_id = ?';
  let params = [req.usuario.empresa_id];

  if (req.usuario.is_super_admin) {
    sql = 'SELECT produtos.*, empresas.nome as nome_empresa FROM produtos JOIN empresas ON empresas.id = produtos.empresa_id';
    params = [];
  }

  db.all(sql, params, (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

// Cadastrar Produto (Protegido por verificação de empresa ativa)
app.post('/produtos', autenticarToken, verificarEmpresaAtivaParaEscrita, (req, res) => {
  const { nome, quantidade, preco, estoque_minimo } = req.body;
  if (req.usuario.is_super_admin) {
    return res.status(400).json({ error: 'Super Admin deve gerenciar produtos logado na conta da empresa correspondente' });
  }

  const sql = 'INSERT INTO produtos (nome, quantidade, preco, estoque_minimo, empresa_id) VALUES (?, ?, ?, ?, ?)';
  db.run(sql, [nome, quantidade, preco, estoque_minimo, req.usuario.empresa_id], function(err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ id: this.lastID, nome, quantidade, preco, estoque_minimo });
  });
});

// Alterar Quantidade (Protegido por verificação de empresa ativa)
app.put('/produtos/:id/quantidade', autenticarToken, verificarEmpresaAtivaParaEscrita, (req, res) => {
  const { id } = req.params;
  const delta = parseInt(req.body.delta, 10);

  if (isNaN(delta)) {
    return res.status(400).json({ error: 'Quantidade inválida' });
  }

  let sql = 'UPDATE produtos SET quantidade = quantidade + ? WHERE id = ? AND empresa_id = ? AND (quantidade + ?) >= 0';
  let params = [delta, id, req.usuario.empresa_id, delta];

  if (req.usuario.is_super_admin) {
    sql = 'UPDATE produtos SET quantidade = quantidade + ? WHERE id = ? AND (quantidade + ?) >= 0';
    params = [delta, id, delta];
  }

  db.run(sql, params, function(err) {
    if (err) return res.status(500).json({ error: err.message });
    if (this.changes === 0) {
      return res.status(400).json({ error: 'Estoque insuficiente ou produto não encontrado' });
    }
    res.json({ message: 'Quantidade atualizada' });
  });
});

// Deletar Produto (Protegido por verificação de empresa ativa)
app.delete('/produtos/:id', autenticarToken, verificarEmpresaAtivaParaEscrita, (req, res) => {
  const { id } = req.params;
  let sql = 'DELETE FROM produtos WHERE id = ? AND empresa_id = ?';
  let params = [id, req.usuario.empresa_id];

  if (req.usuario.is_super_admin) {
    sql = 'DELETE FROM produtos WHERE id = ?';
    params = [id];
  }

  db.run(sql, params, function(err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ message: 'Produto removido com sucesso' });
  });
});

// Configuração da porta para o ambiente do Render
const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Servidor rodando na porta ${PORT}`);
});