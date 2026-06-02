# Análise Técnica Completa — Projeto SSI: Chat E2EE

> **Repositório:** [https://github.com/DiogoPais/SSI](https://github.com/DiogoPais/SSI)  
> **Linguagem:** Python 3.11+ | **Biblioteca principal:** `cryptography` | **Transporte:** WebSocket sobre TLS

---

## 1. Visão Geral da Arquitetura

O sistema implementa um **chat com End-to-End Encryption (E2EE)** seguindo um modelo cliente-servidor onde o servidor é tratado como *honesto mas curioso* — nunca tem acesso ao conteúdo das mensagens, mesmo que comprometa a sua base de dados.

### 1.1 Estrutura de Pacotes

```
SSI/
├── common/                 ← Código partilhado cliente+servidor
│   ├── protocol.py         ← Constantes globais (URLs, HKDF labels, MAX_SKIP)
│   ├── crypto.py           ← Primitivas ECDH efémero, AES-GCM, HKDF, PBKDF2
│   ├── pki.py              ← Emissão e verificação de certificados Ed25519
│   └── ratchet.py          ← Implementação do Double Ratchet (RatchetState)
│
├── server/
│   ├── servidor.py         ← Entry point, handler WebSocket principal, estado global
│   ├── auth.py             ← Registo, challenge-response, JWT
│   ├── handlers.py         ← Mensagens, grupos, P2P relay
│   └── persistence.py      ← BD cifrada em disco (servidor)
│
├── client/
│   ├── Cliente.py          ← CLI (interface de linha de comandos)
│   ├── ws_client.py        ← Classe ClienteWS (toda a lógica de rede + cripto)
│   └── crypto.py           ← Inicialização de sessão ratchet + persistência local
│
├── ca_pinned.pub           ← Chave pública da CA (certificate pinning)
├── server.crt              ← Certificado TLS RSA-4096 (self-signed)
└── server.key              ← Chave privada TLS
```

### 1.2 Diagrama de Camadas

```
┌─────────────────────────────────────────────────────────────┐
│                     CAMADA DE APLICAÇÃO                     │
│  Cliente.py (CLI) → ClienteWS (ws_client.py)                │
├─────────────────────────────────────────────────────────────┤
│                    CAMADA CRIPTOGRÁFICA E2EE                 │
│  Double Ratchet (ratchet.py) + PKI (pki.py)                 │
│  Primitivas partilhadas (common/crypto.py)                  │
├─────────────────────────────────────────────────────────────┤
│                    CAMADA DE TRANSPORTE                      │
│  WebSocket Seguro (wss://) com TLS 1.3                      │
│  [O servidor só vê ciphertext E2EE — nunca plaintext]       │
├─────────────────────────────────────────────────────────────┤
│                        SERVIDOR                             │
│  servidor.py → auth.py + handlers.py + persistence.py       │
└─────────────────────────────────────────────────────────────┘
```

---

## 2. Constantes e Configuração Global

**Ficheiro:** `common/protocol.py`

Este módulo define todas as constantes partilhadas entre cliente e servidor. A separação garante que ambos os lados usam exatamente os mesmos parâmetros criptográficos.

```python
MAX_SKIP = 100               # Máximo de mensagens fora-de-ordem em cache

# Labels HKDF — domain separation para cada propósito
HKDF_INFO_ROOT_KEY   = b"double-ratchet-root-v1"
HKDF_INFO_MSG_KEY    = b"double-ratchet-msg-v1"
HKDF_INFO_CHAIN_KEY  = b"double-ratchet-chain-v1"

SERVER_URL  = "wss://localhost:8765"
TLS_CERT    = "server.crt"
TLS_KEY     = "server.key"
DB_FILE     = "estado_servidor.bin"
```

> **Nota de segurança:** Os labels HKDF com sufixo `-v1` garantem *domain separation* — a mesma chave base derivada com labels diferentes produz outputs criptograficamente independentes, prevenindo reutilização cruzada de material de chave.

---

## 3. Arranque do Servidor

**Ficheiro:** `server/servidor.py` → função `main()` e `inicializar_servidor()`

### 3.1 Fluxo de Inicialização

```
main()
  │
  ├─► inicializar_servidor()
  │     │
  │     ├─► Pede master_password (getpass ou env var SERVER_PASSWORD)
  │     │
  │     ├─► [DB existe?]
  │     │     SIM → carregar_estado(master_password)   [persistence.py]
  │     │              └─► Reconstrói: server_priv_key, ca_priv_key,
  │     │                              JWT_SECRET_KEY, users_db,
  │     │                              offline_queue, groups
  │     │
  │     │     NÃO → Gera novas chaves:
  │     │              • X25519PrivateKey.generate()     [chave de transporte]
  │     │              • Ed25519PrivateKey.generate()    [chave da CA]
  │     │              • os.urandom(32)                  [segredo JWT]
  │     │              └─► salvar_estado()               [persistence.py]
  │     │
  │     └─► Escreve ca_pinned.pub com CA_PUB_HEX
  │
  └─► websockets.serve(handler, "localhost", 8765, ssl=ssl_ctx)
        └─► Aguarda conexões em wss://localhost:8765
```

### 3.2 Estado Global do Servidor

| Variável | Tipo | Propósito |
|---|---|---|
| `server_priv_key` | `X25519PrivateKey` | Decifrar payloads de registo/login |
| `SERVER_PUB_HEX` | `str` | Enviado no handshake inicial |
| `ca_priv_key` | `Ed25519PrivateKey` | Assinar certificados de utilizadores |
| `CA_PUB_HEX` | `str` | Enviado no handshake para pinning |
| `JWT_SECRET_KEY` | `bytes` (32) | Assinar/verificar tokens de sessão |
| `users_db` | `dict` | `username → {auth_pub_key, chat_pub_key, cert}` |
| `users_ativos` | `dict` | `username → websocket` (sessões online) |
| `active_challenges` | `dict` | `username → bytes` (desafios de login pendentes) |
| `offline_queue` | `dict` | `username → [payload, ...]` (mensagens offline) |
| `groups` | `dict` | `group_id → {name, members, key_shares}` |

---

## 4. Persistência do Servidor

**Ficheiro:** `server/persistence.py`

### 4.1 `salvar_estado(master_password, server_priv_key, ca_priv_key, jwt_secret, users_db, offline_queue, groups)`

Serializa e cifra todo o estado do servidor para `estado_servidor.bin`:

```
1. Serializa estado → JSON (inclui chaves privadas em hex, users_db, filas, grupos)
2. salt  = os.urandom(16)
3. nonce = os.urandom(12)
4. key   = PBKDF2-SHA256(master_password, salt, iterations=600_000, length=32)
           [via pbkdf2_derive() em common/crypto.py]
5. ct    = AES-256-GCM(key, nonce).encrypt(estado_json)
6. Escreve salt(16) + nonce(12) + ct  →  estado_servidor.bin  [permissões 0o600]
```

> **Porquê PBKDF2 com 600.000 iterações?** É o mínimo recomendado pelo NIST SP 800-132 para derivação de chaves a partir de passwords. Torna ataques de força bruta offline computacionalmente proibitivos — um atacante que roube o ficheiro precisaria de 600.000 operações SHA-256 por tentativa.

### 4.2 `carregar_estado(master_password)`

```
1. Lê estado_servidor.bin
2. Extrai: salt[:16], nonce[16:28], ct[28:]
3. Deriva key via PBKDF2 (mesmos parâmetros)
4. AES-GCM.decrypt(nonce, ct) — falha com exceção se password errada
5. Devolve dict deserializado do JSON
```

### 4.3 `reconstruir_users_db(raw)`

Converte o dict serializado de volta ao formato em memória, preservando `auth_pub_key`, `chat_pub_key` e `cert` por utilizador.

---

## 5. Primitivas Criptográficas Partilhadas

**Ficheiro:** `common/crypto.py`

Este módulo implementa todas as primitivas de baixo nível usadas por cliente e servidor.

### 5.1 `hkdf_derive(ikm, length, info)`

```python
HKDF(SHA-256, length, salt=None, info=info).derive(ikm)
```

Usado em toda a codebase para derivação determinística de chaves. O parâmetro `info` implementa *domain separation*.

### 5.2 `pbkdf2_derive(password, salt, length=32, iterations=600_000)`

```python
PBKDF2HMAC(SHA-256, length, salt, iterations).derive(password.encode())
```

Usado para proteger estados em disco (cliente e servidor). Diferente do HKDF — o PBKDF2 é intencionalmente lento para resistir a ataques de dicionário.

### 5.3 `encriptar_payload(server_pub_hex, payload)` → `(pub_hex, nonce_hex, cifra_hex)`

Mecanismo de cifra para comunicação segura cliente→servidor antes da sessão E2EE estar estabelecida:

```
1. Gera par X25519 EFÉMERO (descartado após uso)
2. ECDH: eph_priv × server_pub → shared_secret
3. AES_key = HKDF(shared_secret, 32, b"e2ee-transport-v1")
4. nonce = os.urandom(12)
5. ct = AES-256-GCM(AES_key, nonce).encrypt(JSON(payload))
6. Devolve (eph_pub_hex, nonce_hex, ct_hex)
```

> **Porquê ECDH efémero e não a chave estática do cliente?** A chave efémera garante que, mesmo que o servidor seja comprometido no futuro, os payloads de registo/login passados não podem ser decifrados (forward secrecy ao nível do transporte).

### 5.4 `desencriptar_payload(server_priv_key, pub_hex, nonce_hex, cifra_hex)`

Inverso de `encriptar_payload`. Usado exclusivamente no servidor para decifrar registos e logins.

### 5.5 `cifrar_chave_grupo(group_key, peer_pub_hex)` → `"eph_pub.nonce.ct"`

```
1. Gera par X25519 EFÉMERO
2. ECDH: eph_priv × peer_pub → shared
3. kek = HKDF(shared, 32, b"group-key-wrap-v1")
4. ct = AES-256-GCM(kek, nonce).encrypt(group_key)
5. Devolve "eph_pub_hex.nonce_hex.ct_hex"
```

### 5.6 `decifrar_chave_grupo(key_share, identity_priv)` → `bytes`

```
1. Parseia "eph_pub_hex.nonce_hex.ct_hex"
2. ECDH: identity_priv × eph_pub → shared
3. kek = HKDF(shared, 32, b"group-key-wrap-v1")
4. group_key = AES-256-GCM(kek).decrypt(nonce, ct)
```

---

## 6. PKI Minimalista

**Ficheiro:** `common/pki.py`

O servidor funciona como **Autoridade de Certificação (CA) self-signed** usando Ed25519. Este é um dos requisitos de valorização do enunciado.

### 6.1 `assinar_certificado(ca_priv_key, username, chat_pub_hex)` → `str`

```
payload = f"{username}|{chat_pub_hex}|{timestamp_unix}".encode()
sig     = Ed25519_sign(ca_priv_key, payload)
return  payload.hex() + "." + sig.hex()
```

Chamada em `server/auth.py` → `handle_register()` imediatamente após registo bem-sucedido.

### 6.2 `verificar_certificado(cert, ca_pub_hex)` → `(username, chat_pub_hex)`

```
1. Parseia cert em payload_hex + sig_hex
2. Ed25519_verify(ca_pub, sig, payload)  ← levanta InvalidSignature se falso
3. Parseia payload: "username|chat_pub_hex|timestamp"
4. Devolve (username, chat_pub_hex)
```

Chamada pelo cliente em `ws_client.py` antes de qualquer troca de mensagem:
- Em `_processar_deliver()` — ao receber mensagem
- Em `enviar_msg()` — antes de enviar
- Em `criar_grupo()` — para cada membro

> **TOFU desativado:** O sistema **não usa Trust On First Use**. Qualquer mensagem sem certificado PKI válido assinado pela CA é **rejeitada imediatamente**, mesmo que a chave pública coincida.

---

## 7. Double Ratchet — Implementação Completa

**Ficheiro:** `common/ratchet.py`

Esta é a peça central do sistema E2EE. Combina dois mecanismos independentes de progressão de chaves.

### 7.1 Diagrama Conceptual do Double Ratchet

```
┌─────────────────────────────────────────────────────────────────┐
│                         ROOT KEY (RK)                           │
│              (seed inicial: 32 bytes nulos)                     │
└──────────────────────────┬──────────────────────────────────────┘
                           │  _kdf_rk(RK, DH_output)
                    ┌──────▼──────┐
                    │  DH RATCHET │  ← executa a cada mudança de ronda
                    │  (X25519)   │    gera novo par efémero por ronda
                    └──────┬──────┘
              ┌────────────┼────────────┐
              │            │            │
       ┌──────▼──────┐     │     ┌──────▼──────┐
       │ SEND CHAIN  │     │     │ RECV CHAIN  │
       │    KEY      │     │     │    KEY      │
       └──────┬──────┘     │     └──────┬──────┘
              │ _kdf_ck()  │            │ _kdf_ck()
         ┌────▼────┐       │       ┌────▼────┐
         │ MSG KEY │       │       │ MSG KEY │
         │  msg #1 │       │       │  msg #1 │
         └─────────┘       │       └─────────┘
              │ _kdf_ck()  │            │
         ┌────▼────┐       │       ┌────▼────┐
         │ MSG KEY │       │       │ MSG KEY │
         │  msg #2 │       │       │  msg #2 │
         └─────────┘       │       └─────────┘
                           │
                    [nova ronda DH]
                           │
                    ┌──────▼──────┐
                    │  NOVO DH    │
                    │  RATCHET    │
                    └─────────────┘
```

### 7.2 `_kdf_rk(root_key, dh_out)` → `(new_root_key, chain_key)`

```python
out = HKDF(SHA-256, 64, salt=None, info=HKDF_INFO_ROOT_KEY).derive(dh_out + root_key)
return out[:32], out[32:]
```

Mistura `dh_out` com `root_key` para que a entropia **acumule** — mesmo que um DH exchange seja fraco, a root key já contém entropia das rondas anteriores.

### 7.3 `_kdf_ck(chain_key)` → `(new_chain_key, msg_key)`

```python
msg_key = HKDF(SHA-256, 32, salt=None, info=HKDF_INFO_MSG_KEY).derive(chain_key)
new_ck  = HKDF(SHA-256, 32, salt=None, info=HKDF_INFO_CHAIN_KEY).derive(chain_key)
return new_ck, msg_key
```

A `msg_key` é **descartada** após uso. A `new_chain_key` avança o estado. Isto garante **forward secrecy simétrico** — comprometer a chain key atual não permite decifrar mensagens anteriores.

### 7.4 `class RatchetState` — Construtor e Inicialização

**Sessão Nova (root_key = None):**

```
Se is_initiator = True:
  1. Gera par X25519 EFÉMERO  (eph_priv, eph_pub)
     [NUNCA a chave estática — previne ataque de correlação]
  2. dh_out = eph_priv.exchange(peer_static_pub)
  3. root_key, send_chain_key = _kdf_rk(bytes(32), dh_out)
  4. recv_chain_key = None  (aguarda resposta do peer)

Se is_initiator = False (recetor):
  1. dh_send_priv = my_static_priv  (posição de partida)
  2. send_chain_key = None
  3. recv_chain_key = None
  [Tudo inicializado em _dh_ratchet_recv() na primeira mensagem]
```

**Restauro do Disco:**

Quando `root_key` é fornecido (path `from_dict()`), todos os campos são reconstruídos diretamente sem novo DH.

### 7.5 `_dh_ratchet_recv(their_pub_hex)`

Executado **sempre que a chave pública do remetente muda** (início de nova ronda DH):

```
Passo 1 — Derivar recv_chain_key:
  dh_out1 = dh_send_priv.exchange(their_pub)
  root_key, recv_chain_key = _kdf_rk(root_key, dh_out1)
  dh_recv_pub_hex = their_pub_hex

Passo 2 — Novo par DH de envio + derivar send_chain_key:
  new_priv = X25519PrivateKey.generate()   ← par NOVO, anterior descartado
  dh_send_priv = new_priv
  dh_out2 = new_priv.exchange(their_pub)
  root_key, send_chain_key = _kdf_rk(root_key, dh_out2)

Passo 3 — Reset sequências:
  recv_seq = 0
  send_seq = 0
  dh_ratchet_count += 1
```

> **Forward secrecy ao nível DH:** O par `dh_send_priv` anterior é destruído e nunca mais recuperável. Mesmo que um atacante comprometa a memória do processo no futuro, não consegue reconstruir as chaves de rondas anteriores.

### 7.6 `encrypt(plaintext)` → `bytes`

```
1. msg_key = _advance_send()     → _kdf_ck(send_chain_key) → descarta msg_key anterior
2. send_seq += 1
3. nonce    = os.urandom(12)     [96 bits, gerado fresco por mensagem]
4. dh_pub_b = bytes.fromhex(dh_send_pub_hex)   [32 bytes]
5. seq_b    = struct.pack("!I", send_seq)        [4 bytes, big-endian]
6. header   = dh_pub_b + seq_b                  [36 bytes — AAD]
7. ct       = AES-256-GCM(msg_key, nonce).encrypt(plaintext.encode(), aad=header)

Payload final:
┌────────┬──────────────────┬──────────┬───────────────┐
│ nonce  │   dh_pub_raw     │   seq    │  ciphertext   │
│ 12 B   │     32 B         │   4 B    │   variável    │
└────────┴──────────────────┴──────────┴───────────────┘
         ←────────────── AAD (autenticado) ────────────→
```

O header (chave DH + sequência) é autenticado pelo MAC do AES-GCM sem ser cifrado, permitindo ao recetor processar o ratchet DH antes de decifrar.

### 7.7 `decrypt(payload)` → `str`

```
1. Extrai: nonce[:12], dh_pub[12:44], seq[44:48], ct[48:]
2. their_pub_hex = dh_pub.hex()
3. msg_seq = struct.unpack("!I", seq_b)[0]

   ┌─ Cache? ──────────────────────────────────────────┐
   │ (their_pub_hex, msg_seq) in skipped?               │
   │   SIM → usa msg_key da cache, decifra, devolve    │
   └───────────────────────────────────────────────────┘

   ┌─ DH Ratchet necessário? ──────────────────────────┐
   │ their_pub_hex != dh_recv_pub_hex?                  │
   │   SIM → _guardar_chaves_saltadas(dh_recv_pub_hex) │
   │          _dh_ratchet_recv(their_pub_hex)           │
   │          recv_seq = 0                              │
   └───────────────────────────────────────────────────┘

   ┌─ Anti-Replay ─────────────────────────────────────┐
   │ msg_seq <= recv_seq?                               │
   │   SIM → ValueError("Replay Attack detetado!")     │
   └───────────────────────────────────────────────────┘

   ┌─ Mensagens perdidas ──────────────────────────────┐
   │ msg_seq > recv_seq + 1?                            │
   │   SIM → _guardar_chaves_saltadas(até msg_seq - 1) │
   └───────────────────────────────────────────────────┘

4. msg_key = _advance_recv()
5. recv_seq = msg_seq
6. return AES-256-GCM(msg_key, nonce).decrypt(ct, aad=header).decode()
```

### 7.8 `_guardar_chaves_saltadas(their_pub_hex, ate_seq)`

Avança o ratchet simétrico sem decifrar, guardando as `msg_key` geradas em `skipped`:

```python
skipped[(their_pub_hex, seq)] = msg_key   # para cada seq entre recv_seq e ate_seq
```

Limite: `MAX_SKIP = 100` chaves. Acima deste valor → `ValueError` (previne ataques de exaustão de memória).

### 7.9 Serialização: `to_dict()` / `from_dict()`

Toda a sessão é serializada para dict (hexdump de chaves binárias) para ser guardada no estado local cifrado. A chave `skipped` é serializada como `"dh_pub_hex|seq" → msg_key_hex`.

---

## 8. Persistência do Cliente

**Ficheiro:** `client/crypto.py`

### 8.1 `iniciar_sessao_ratchet(my_username, peer_username, my_static_priv, peer_static_pub_hex, is_initiator)` → `RatchetState`

```python
return RatchetState(
    shared_secret       = bytes(32),   # semente nula — sobreposta no 1.º DH
    is_initiator        = is_initiator,
    my_static_priv      = my_static_priv,
    peer_static_pub_hex = peer_static_pub_hex,
)
```

A semente `bytes(32)` é irrelevante — o construtor de `RatchetState` executa imediatamente um DH exchange que a substitui.

### 8.2 `guardar_estado_local(username, password, identity_priv, auth_priv, sessions, trusted_keys, my_cert, ca_pub_hex, groups)`

```
1. Serializa tudo para JSON:
   {
     identity_priv: hex,
     auth_priv: hex,
     my_cert: str,
     ca_pub_hex: str,
     sessions: {peer: RatchetState.to_dict()},
     trusted_keys: {},
     groups: {group_id: {...}}
   }
2. salt  = os.urandom(16)
3. kek   = PBKDF2-SHA256(password, salt, 600_000 iter, 32 bytes)
4. nonce = os.urandom(12)
5. ct    = AES-256-GCM(kek, nonce).encrypt(estado_json)
6. Escreve estado_<username>.bin [salt(16) + nonce(12) + ct]
   com permissões 0o600 (apenas o dono pode ler)
```

### 8.3 `carregar_estado_local(username, password)` → `tuple`

Processo inverso. Se a password for errada, o AES-GCM falha na verificação do MAC e levanta exceção — a própria cifragem serve de autenticação da password.

Devolve:
```python
(identity_priv, auth_priv, sessions, trusted_keys, my_cert, ca_pub_hex, groups)
```

---

## 9. Handshake Cliente-Servidor (TLS + Identidade E2EE)

**Ficheiro:** `client/ws_client.py` → `__aenter__()`  
**Ficheiro:** `server/servidor.py` → `handler()`

### 9.1 Diagrama do Handshake Completo

```
CLIENTE                                      SERVIDOR
   │                                            │
   │  [Lê ca_pinned.pub — CA_PIN]               │
   │  [Verifica se server.crt existe]            │
   │  [Configura SSLContext com server.crt]      │
   │                                            │
   │─── TLS ClientHello ────────────────────────►│
   │◄── TLS ServerHello + Certificado TLS ───────│
   │  [Valida certificado RSA do servidor]        │
   │  [TLS handshake completo]                   │
   │                                            │
   │  [servidor gera: assinatura = Ed25519_sign(ca_priv, SERVER_PUB_HEX)]
   │◄── {server_pub, ca_pub, sig} ──────────────│
   │                                            │
   │  [1] ca_pub == CA_PIN ?                    │
   │         NÃO → fecha + "ALERTA MITM"        │
   │                                            │
   │  [2] Ed25519_verify(ca_pub, sig, server_pub) ?
   │         NÃO → fecha + "Assinatura falsa"   │
   │                                            │
   │  [Guarda server_pub para cifra de transporte]
   │  "Ligação E2EE estabelecida"               │
```

**Garantia:** Um atacante MITM não consegue:
- Fornecer uma CA diferente (bloqueado pelo pinning local)
- Falsificar a assinatura (não tem `ca_priv_key`)
- Substituir `server_pub` (assinatura cobre exactamente esse campo)

---

## 10. Registo de Utilizador

**Ficheiro:** `client/ws_client.py` → `registar(username, password)`  
**Ficheiro:** `server/auth.py` → `handle_register()`

### 10.1 Diagrama do Fluxo de Registo

```
CLIENTE                                           SERVIDOR
   │                                                 │
   ├─ Gera identity_priv (X25519PrivateKey)          │
   ├─ Gera auth_priv     (Ed25519PrivateKey)          │
   │                                                 │
   │  payload = {auth_pub_key, chat_pub_key}          │
   │  (pub, nonce, cifra) = encriptar_payload(server_pub, payload)
   │  [ECDH efémero × server_pub → AES-256-GCM]      │
   │                                                 │
   │──{action:"register", username, pub, nonce, cifra}──►│
   │                                                 │
   │                          desencriptar_payload(server_priv, pub, nonce, cifra)
   │                          Ed25519PublicKey.from_public_bytes(auth_pub_key) [validação]
   │                          cert = assinar_certificado(ca_priv, username, chat_pub_key)
   │                          users_db[username] = {auth_pub_key, chat_pub_key, cert}
   │                          salvar_estado()
   │                                                 │
   │◄─────────────{status:"ok", cert} ───────────────│
   │                                                 │
   ├─ my_cert = cert
   └─ guardar_estado_local(username, password, ...)
      [cifra tudo com PBKDF2 + AES-GCM → estado_<username>.bin]
```

### 10.2 O que o servidor guarda por utilizador

```python
users_db[username] = {
    "auth_pub_key": auth_pub_hex,   # Ed25519 pública — para verificar logins
    "chat_pub_key": chat_pub_hex,   # X25519 pública  — para ratchet E2EE
    "cert":         cert_hex,       # Certificado PKI assinado pela CA
}
```

> **Nota:** O servidor **nunca guarda passwords** nem hashes de passwords. A autenticação é feita exclusivamente por criptografia de chave pública (Ed25519 challenge-response).

---

## 11. Login — Challenge-Response Ed25519

**Ficheiro:** `client/ws_client.py` → `login(username, password)`  
**Ficheiro:** `server/auth.py` → `handle_get_challenge()` e `handle_login()`

### 11.1 Diagrama do Protocolo de Login

```
CLIENTE                                              SERVIDOR
   │                                                    │
   │──── {action:"get_challenge", username} ────────────►│
   │                              challenge = os.urandom(32)
   │                              active_challenges[username] = challenge
   │◄─── {status:"ok", challenge: challenge.hex()} ──────│
   │                                                    │
   │  [Carrega estado local]                            │
   │  carregar_estado_local(username, password)         │
   │  [Decifra estado_<username>.bin com PBKDF2+AES-GCM]│
   │  → obtém auth_priv, identity_priv, sessions, ...  │
   │                                                    │
   │  signature = auth_priv.sign(challenge)   [Ed25519] │
   │                                                    │
   │  payload = {"signature": signature.hex()}          │
   │  (pub, nonce, cifra) = encriptar_payload(server_pub, payload)
   │                                                    │
   │──── {action:"login", username, pub, nonce, cifra} ─►│
   │                                                    │
   │               desencriptar_payload(server_priv, ...)
   │               challenge = active_challenges.pop(username)
   │               auth_pub = Ed25519PublicKey(users_db[username]["auth_pub_key"])
   │               auth_pub.verify(signature, challenge)
   │               [Levanta InvalidSignature se falso]  │
   │               token = JWT(username, exp=+2h, secret=JWT_SECRET_KEY)
   │                                                    │
   │◄─── {status:"ok", token, ca_pub, cert} ────────────│
   │                                                    │
   │  self._token = token
   │  users_ativos[username] = websocket
   │  asyncio.create_task(_escutar())    ← inicia loop de receção
   │──── {action:"ready", token} ───────────────────────►│
   │                              [entrega offline_queue]│
```

### 11.2 Emissão e Verificação de JWT

**Ficheiro:** `server/auth.py` → `emitir_token()` e `verificar_token()`

```python
# Emissão
jwt.encode({"username": username, "exp": now + 2h}, JWT_SECRET_KEY, algorithm="HS256")

# Verificação (em todos os handlers autenticados)
jwt.decode(token, JWT_SECRET_KEY, algorithms=["HS256"])["username"]
# Levanta ExpiredSignatureError ou InvalidTokenError automaticamente
```

O JWT é verificado em **todas** as operações que requerem autenticação: `get_key`, `msg`, `create_group`, `group_msg`, `p2p_signal`.

---

## 12. Envio de Mensagem Direta

**Ficheiro:** `client/ws_client.py` → `enviar_msg(token, to, texto)`  
**Ficheiro:** `server/handlers.py` → `handle_msg()`

### 12.1 Diagrama do Envio

```
CLIENTE A                          SERVIDOR                    CLIENTE B
   │                                  │                           │
   │  [B online via P2P?]             │                           │
   │    SIM → _enviar_p2p()           │                           │
   │                                  │                           │
   │── {action:"get_key", target:"B"} ──►│                        │
   │◄── {pub_key, cert} ──────────────│                           │
   │                                  │                           │
   │  verificar_certificado(cert, ca_pub_hex)
   │  [Ed25519_verify → (username, chat_pub_hex)]
   │  [cert_user == "B" && cert_pub == pub_key ?]
   │    NÃO → rejeita ("Possível MITM")│                          │
   │                                  │                           │
   │  [Sessão com B existe?]          │                           │
   │    NÃO → iniciar_sessao_ratchet(my, B, identity_priv, pub_B, is_initiator=True)
   │           → RatchetState (DH inicial com chave efémera)     │
   │                                  │                           │
   │  ct = sessions["B"].encrypt(texto)
   │  [Ratchet simétrico + DH pub efémero no payload]            │
   │  guardar_estado_local()          │                           │
   │                                  │                           │
   │── {action:"msg", to:"B", data:ct.hex(), token} ──►│         │
   │                                  │                           │
   │               verificar_token(token)                         │
   │               [B online?]        │                           │
   │               SIM → create_task(B.send({action:"deliver",...}))
   │               NÃO → offline_queue["B"].append(...)          │
   │                      salvar_estado()                        │
   │◄── {status:"ok"} ───────────────│                           │
   │                                  │  {action:"deliver", from:"A",│
   │                                  │   data:ct.hex, pub_key, cert}►│
   │                                  │                           │
   │                                  │  verificar_certificado(cert_A)
   │                                  │  [Sessão com A existe?]  │
   │                                  │    NÃO → iniciar_sessao_ratchet(..., is_initiator=False)
   │                                  │  texto = sessions["A"].decrypt(ct)
   │                                  │  [DH ratchet automático na 1ª mensagem]
```

### 12.2 `_processar_deliver(msg)` — Receção

**Ficheiro:** `client/ws_client.py`

```
1. Verifica presença de peer_pub_hex — se ausente, rejeita
2. Verifica presença de cert — se ausente, rejeita (TOFU desativado)
3. verificar_certificado(cert, ca_pub_hex)
   → cert_user, cert_pub = resultado
4. cert_user == remetente && cert_pub == peer_pub_hex ?
   NÃO → rejeita ("Possível ataque")
5. Sessão existe?
   NÃO → iniciar_sessao_ratchet(..., is_initiator=False)
6. texto = sessions[remetente].decrypt(msg["data"])
7. guardar_estado_local()
```

---

## 13. Mensagens Offline

**Ficheiro:** `server/handlers.py` → `handle_msg()`  
**Ficheiro:** `server/servidor.py` → `handler()` (bloco `action == "ready"`)

```
ENVIO (destinatário offline):
  offline_queue.setdefault(destinatario, []).append(payload_deliver)
  salvar_estado()   ← persiste imediatamente

ENTREGA (destinatário conecta):
  cliente → {action:"ready", token}
  servidor → pendentes = offline_queue.pop(username, [])
  for mp in pendentes:
      await websocket.send(json.dumps(mp))
  salvar_estado()   ← remove da fila
```

> **Nota de segurança:** O servidor guarda o ciphertext E2EE na fila offline — **nunca o plaintext**. Mesmo que um atacante aceda à BD do servidor, as mensagens offline são ilegíveis.

---

## 14. Grupos de Chat

**Ficheiro:** `client/ws_client.py` → `criar_grupo()`, `enviar_grupo()`, `_processar_group_deliver()`  
**Ficheiro:** `server/handlers.py` → `handle_create_group()`, `handle_group_msg()`

### 14.1 Diagrama de Criação de Grupo

```
CRIADOR (A)                        SERVIDOR           MEMBROS (B, C)
   │                                  │                    │
   │  group_key = os.urandom(32)      │                    │
   │                                  │                    │
   │  Para cada membro M:             │                    │
   │    get_key(M) → pub_M, cert_M    │                    │
   │    verificar_certificado(cert_M) │                    │
   │    key_shares[M] = cifrar_chave_grupo(group_key, pub_M)
   │    [ECDH efémero × pub_M → AES-GCM(group_key)]       │
   │                                  │                    │
   │── {action:"create_group", name, members, key_shares} ►│
   │               group_id = os.urandom(8).hex()          │
   │               groups[group_id] = {name, members, key_shares}
   │               Para B,C: push {action:"group_invite",  │
   │                                key_share: key_shares[M]}
   │◄── {status:"ok", group_id} ─────│                    │
   │                                  │──group_invite ────►│
   │  _inicializar_estado_grupo(...)  │                    │
   │                                  │  decifrar_chave_grupo(key_share, identity_priv_B)
   │                                  │  _inicializar_estado_grupo(...)
```

### 14.2 `_inicializar_estado_grupo(group_id, nome, membros, group_key)`

Para cada membro, deriva uma **chain key individual** via HKDF:

```python
for m in membros:
    chain = HKDF(SHA-256, 32, salt=None, info=m.encode()).derive(group_key)
    chains[m] = chain.hex()

groups[group_id] = {
    "name":    nome,
    "members": membros,
    "chains":  chains,          # {membro: chain_key_hex}
    "seqs":    {m: 0 for m in membros},
    "skipped": {},              # cache de mensagens fora-de-ordem
}
```

> Cada membro tem uma chain separada para *envio*, derivada deterministicamente com o seu username como info do HKDF. Todos os outros membros têm a mesma chain para *receber* desse membro — assim, qualquer membro pode verificar mensagens de qualquer outro sem troca adicional de chaves.

### 14.3 `enviar_grupo(token, group_id, texto)`

```
1. my_chain   = groups[group_id]["chains"][my_user]
2. meu_seq    = groups[group_id]["seqs"][my_user] + 1
3. nova_chain, msg_key = _kdf_ck(my_chain)    [ratchet simétrico]
4. Actualiza chains[my_user] = nova_chain
5. nonce = os.urandom(12)
6. seq_b = struct.pack("!I", meu_seq)          [4 bytes]
7. aad   = my_user.encode() + seq_b            [AAD autenticado]
8. ct    = AES-256-GCM(msg_key, nonce).encrypt(texto, aad)
9. Envia: nonce(12) + seq_b(4) + ct
```

### 14.4 `_processar_group_deliver(msg)` — Receção de Grupo

```
raw = bytes.fromhex(msg["data"])
nonce(12), seq_b(4), ct = raw[:12], raw[12:16], raw[16:]
msg_seq = struct.unpack("!I", seq_b)[0]

cache_key = f"{remetente}_{msg_seq}"

1. cache_key in skipped?
     SIM → msg_key = skipped.pop(cache_key)

2. NÃO:
   chain_remetente = chains[remetente]
   seq_atual = seqs[remetente]

   msg_seq <= seq_atual? → rejeita (replay)

   while seq_atual < msg_seq:
       seq_atual += 1
       chain_remetente, gerada_key = _kdf_ck(chain_remetente)
       if seq_atual < msg_seq:
           skipped[f"{remetente}_{seq_atual}"] = gerada_key

3. aad   = remetente.encode() + seq_b
4. texto = AES-256-GCM(msg_key, nonce).decrypt(ct, aad)
```

---

## 15. Modo P2P Descentralizado

**Ficheiro:** `client/ws_client.py` → `iniciar_p2p_server()`, `convidar_p2p()`, `_processar_p2p_signal()`  
**Ficheiro:** `server/handlers.py` → `handle_p2p_signal()`

### 15.1 Diagrama do Estabelecimento P2P

```
CLIENTE A                        SERVIDOR                    CLIENTE B
   │                                │                           │
   │  iniciar_p2p_server(porta)     │                           │
   │  [WebSocket local em ws://localhost:porta]                  │
   │  p2p_secret = secrets.token_hex(16)                        │
   │  _expected_p2p_tokens["B"] = p2p_secret                    │
   │                                │                           │
   │── {action:"p2p_signal",        │                           │
   │    to:"B", token,              │                           │
   │    data:{uri, p2p_secret}} ────►│                          │
   │                                │                           │
   │               verificar_token()│                           │
   │               [relay opaco — não inspeciona data]          │
   │               ──{action:"p2p_signal", from:"A", data} ────►│
   │◄── {status:"ok"} ──────────────│                           │
   │                                │                           │
   │                                │  p2p_ws = websockets.connect(uri)
   │                                │  p2p_ws.send({action:"p2p_hello",
   │                                │               from:"B", p2p_secret})
   │                                │                           │
   │  [p2p_handler recebe p2p_hello]│                           │
   │  secrets.compare_digest(esperado, recebido)?               │
   │    NÃO → fecha (1008)          │                           │
   │    SIM → _p2p_peers["B"] = ws  │                           │
   │           asyncio.create_task(_escutar_p2p("B", ws))      │
   │                                │                           │
   │◄════════ Ligação P2P direta (sem passar pelo servidor) ════►│
   │  ct = sessions["B"].encrypt(texto)   [mesmo Double Ratchet]│
   │── {action:"p2p_msg", data:ct.hex()} ──────────────────────►│
```

### 15.2 Segurança do P2P

- O `p2p_secret` é gerado com `secrets.token_hex(16)` (128 bits de entropia) e comparado com `secrets.compare_digest()` para resistir a timing attacks.
- O servidor apenas retransmite o sinal — **não tem acesso ao `p2p_secret`** (está dentro do campo `data` que o servidor repassa sem interpretar).
- A cifragem das mensagens P2P usa exatamente o mesmo `RatchetState` já estabelecido para aquele peer — não há nova troca de chaves.

---

## 16. Handler WebSocket Principal do Servidor

**Ficheiro:** `server/servidor.py` → `handler(websocket)`

### 16.1 Tabela de Despacho de Ações

| Ação | Handler | Requer Token? |
|---|---|---|
| `register` | `auth.handle_register()` | Não |
| `get_challenge` | `auth.handle_get_challenge()` | Não |
| `login` | `auth.handle_login()` | Não (usa challenge) |
| `ready` | inline: entrega offline_queue | Não (pós-login) |
| `get_key` | `auth.handle_get_key()` | Sim (JWT) |
| `msg` | `handlers.handle_msg()` | Sim (JWT) |
| `create_group` | `handlers.handle_create_group()` | Sim (JWT) |
| `list_groups` | `handlers.handle_list_groups()` | Sim (JWT) |
| `get_group_key` | `handlers.handle_get_group_key()` | Sim (JWT) |
| `group_msg` | `handlers.handle_group_msg()` | Sim (JWT) |
| `p2p_signal` | `handlers.handle_p2p_signal()` | Sim (JWT) |
| `ping` | inline | Não |
| `logout` | inline | Não |

### 16.2 Loop de Receção do Cliente — `_escutar()`

**Ficheiro:** `client/ws_client.py`

```python
async def _escutar(self):
    async for raw in self.ws:
        msg    = json.loads(raw)
        action = msg.get("action")
        if action == "deliver":
            await self._processar_deliver(msg)
        elif action == "group_deliver":
            await self._processar_group_deliver(msg)
        elif action == "group_invite":
            await self._processar_group_invite(msg)
        elif action == "p2p_signal":
            await self._processar_p2p_signal(msg)
        elif self._cmd_future and not self._cmd_future.done():
            self._cmd_future.set_result(msg)   # resposta a um comando ativo
```

O `_cmd_future` resolve o problema de multiplexagem: quando o cliente envia um comando e aguarda resposta, cria um `asyncio.Future`. Mensagens push do servidor (deliver, invite) vão para os handlers; respostas a comandos resolvem o future.

### 16.3 `_enviar(msg)` — Envio Thread-Safe

```python
async def _enviar(self, msg: dict) -> dict:
    if self._escuta_task is not None:       # loop ativo
        async with self._send_lock:         # mutex para evitar interleaving
            self._cmd_future = loop.create_future()
            await self.ws.send(json.dumps(msg))
            resposta = await self._cmd_future
            self._cmd_future = None
            return resposta
    else:                                   # antes de login (sem loop)
        await self.ws.send(json.dumps(msg))
        return json.loads(await self.ws.recv())
```

O `_send_lock` (asyncio.Lock) garante que apenas um comando é enviado de cada vez, evitando mistura de respostas.

---

## 17. Interface de Linha de Comandos (CLI)

**Ficheiro:** `client/Cliente.py` → `main()`

A CLI é uma camada puramente de interação — não contém lógica de segurança. Parseia comandos textuais e delega em `ClienteWS`.

### 17.1 Tabela de Comandos

| Comando | Método chamado | Descrição |
|---|---|---|
| `register <user>` | `ClienteWS.registar()` | Registo com nova keypair |
| `login <user>` | `ClienteWS.login()` | Challenge-response Ed25519 |
| `logout` | `ClienteWS.logout()` | Limpa estado e desconecta |
| `msg <dest> <texto>` | `ClienteWS.enviar_msg()` | Mensagem E2EE direta |
| `list` | — | Lista sessões ativas |
| `group create <nome> <m1>...` | `ClienteWS.criar_grupo()` | Cria grupo com chave partilhada |
| `group list` | — | Lista grupos do utilizador |
| `group msg <nome> <texto>` | `ClienteWS.enviar_grupo()` | Mensagem de grupo E2EE |
| `p2p start [porta]` | `ClienteWS.iniciar_p2p_server()` | Abre WebSocket P2P local |
| `p2p stop` | `ClienteWS.parar_p2p_server()` | Fecha servidor P2P |
| `p2p invite <peer> [porta]` | `ClienteWS.convidar_p2p()` | Convida peer para P2P |

---

## 18. Modelo de Segurança — Análise Completa

### 18.1 Primitivas Utilizadas e Justificação

| Primitiva | Uso | Justificação |
|---|---|---|
| **X25519** | ECDH para DH ratchet e transporte | Curva de alta segurança (128 bits), resistente a side-channel, sem parâmetros fracos |
| **Ed25519** | Assinaturas (CA, challenge-response) | Determinístico, resistente a nonce reutilizado, 128 bits de segurança |
| **AES-256-GCM** | Cifra autenticada de mensagens | AEAD — confidencialidade + integridade + autenticidade numa primitiva |
| **HKDF-SHA256** | Derivação de chaves de sessão | KDF segura, com domain separation via campo `info` |
| **PBKDF2-SHA256 (600k)** | Proteção de estados em disco | Slowing function — resistência a ataques de dicionário offline |
| **JWT HS256** | Tokens de sessão servidor | Autenticação stateless por sessão WebSocket |

### 18.2 Garantias de Segurança

| Propriedade | Mecanismo | Onde |
|---|---|---|
| **Confidencialidade E2E** | Double Ratchet — servidor nunca vê plaintext | `ratchet.py` |
| **Integridade** | AES-GCM MAC em cada mensagem; AAD autentica header | `ratchet.py` |
| **Autenticidade do peer** | PKI Ed25519 — verifica cert antes de cada mensagem | `ws_client.py`, `pki.py` |
| **Autenticidade do servidor** | Certificate pinning + assinatura Ed25519 de server_pub | `ws_client.py` |
| **Forward Secrecy** | DH ratchet descarta chaves antigas por ronda | `ratchet.py` |
| **Break-in Recovery** | DH ratchet introduz nova entropia a cada ronda | `ratchet.py` |
| **Anti-Replay** | Números de sequência verificados em receive | `ratchet.py` |
| **Proteção MITM** | TLS + pinning CA + assinatura de server_pub | `ws_client.py` |
| **Servidor curioso** | Servidor guarda apenas ciphertext, chaves públicas e cert | `handlers.py`, `auth.py` |
| **Dados em disco** | PBKDF2 + AES-GCM — ilegíveis sem password | `crypto.py`, `persistence.py` |

### 18.3 Limitações Conhecidas

- **Sem rotação de chaves de grupo:** A `group_key` é estática; se comprometida, todas as mensagens futuras (até nova criação de grupo) ficam vulneráveis. Não há ratchet DH para grupos.
- **JWT sem revogação:** Um token comprometido é válido até expirar (2h). Não há blacklist.
- **server.key committed:** O ficheiro `server.key` (chave privada TLS) está no repositório — em produção, deveria estar fora do controlo de versão.
- **P2P sem TLS:** A ligação P2P direta usa WebSocket sem TLS (`ws://`), dependendo apenas do `p2p_secret` e da cifragem E2EE do ratchet para segurança.
- **Labels HKDF sem versão de grupo:** O campo `info` no HKDF de grupo usa `m.encode()` — suficiente para separação, mas não inclui `group_id`, permitindo teoricamente colisão se dois grupos tiverem membros idênticos.

---

## 19. Fluxo Completo — Do Arranque ao Chat

```
1. ARRANQUE SERVIDOR
   servidor.py::main()
   └─► inicializar_servidor()
         ├─ carregar_estado() / gerar chaves novas
         └─ escreve ca_pinned.pub

2. ARRANQUE CLIENTE
   Cliente.py::main()
   └─► async with ClienteWS() as c:
         └─► __aenter__()
               ├─ TLS connect → wss://localhost:8765
               ├─ Recebe {server_pub, ca_pub, sig}
               ├─ Verifica CA pin + assinatura Ed25519
               └─ Guarda server_pub

3. REGISTO
   CLI: "register alice"  →  c.registar("alice", password)
   ├─ Gera X25519 + Ed25519 keypairs
   ├─ encriptar_payload(server_pub, {auth_pub, chat_pub})
   ├─ Servidor: emite cert PKI, guarda users_db
   └─ guardar_estado_local() → estado_alice.bin [cifrado]

4. LOGIN
   CLI: "login alice"  →  c.login("alice", password)
   ├─ get_challenge → recebe 32 bytes aleatórios
   ├─ carregar_estado_local() → decifra estado_alice.bin
   ├─ auth_priv.sign(challenge) → envia cifrado para servidor
   ├─ Servidor: Ed25519_verify → emite JWT (2h)
   ├─ asyncio.create_task(_escutar()) → loop contínuo
   └─ {action:"ready"} → entrega offline_queue

5. ENVIO DE MENSAGEM
   CLI: "msg bob Olá!"  →  c.enviar_msg(token, "bob", "Olá!")
   ├─ get_key("bob") → pub_bob, cert_bob
   ├─ verificar_certificado(cert_bob, ca_pub_hex) [PKI]
   ├─ iniciar_sessao_ratchet(..., is_initiator=True) [1ª vez]
   │   └─ ECDH efémero × pub_bob → send_chain_key
   ├─ sessions["bob"].encrypt("Olá!") → Double Ratchet
   │   ├─ _kdf_ck(send_chain_key) → msg_key
   │   └─ AES-256-GCM(msg_key, nonce, aad=dh_pub+seq)
   ├─ guardar_estado_local()
   └─ {action:"msg", data:ct.hex} → servidor

6. RECEÇÃO
   [_escutar() recebe {action:"deliver",...}]
   └─► _processar_deliver(msg)
         ├─ verificar_certificado(cert_alice, ca_pub_hex) [PKI]
         ├─ iniciar_sessao_ratchet(..., is_initiator=False) [1ª vez]
         │   └─ DH ratchet ativado no primeiro decrypt
         ├─ sessions["alice"].decrypt(ct) → Double Ratchet
         │   ├─ DH ratchet: _dh_ratchet_recv(eph_pub_alice)
         │   └─ AES-256-GCM.decrypt → "Olá!"
         └─ guardar_estado_local()
```

---

*Documento gerado a partir da análise do código-fonte do repositório [DiogoPais/SSI](https://github.com/DiogoPais/SSI).*
