# Cyber Security 33506

Opção 1 da avaliação A1/3. Dois processos Python implementam OAuth 2.0 Authorization Code com PKCE S256 e OpenID Connect. As páginas usam HTML renderizado no servidor e Bootstrap 5.3 com tema escuro no provedor e tema claro no portal.

| Componente | Endereço padrão | Banco SQLite |
| --- | --- | --- |
| Provedor de identidade | `https://127.0.0.1:8444` | `var/provider.sqlite3` |
| Portal | `https://localhost:8443` | `var/client.sqlite3` |

Os hosts diferentes isolam os cookies por serviço. As portas podem ser configuradas nas URLs de ambiente.

## Estrutura do código

| Arquivo ou pasta | Responsabilidade |
| --- | --- |
| `provider/server.py` e `client/server.py` | Carregam a configuração e iniciam cada servidor HTTPS. O servidor do provedor também oferece os comandos de administração. |
| `provider/controller.py` e `client/controller.py` | Definem as rotas, processam as requisições e escolhem a página ou a resposta JSON. |
| `provider/templates/` e `client/templates/` | Contêm os arquivos HTML de cada serviço. |
| `provider/store.py` e `client/store.py` | Inicializam os bancos SQLite e concentram operações de persistência, como cadastro e sessão. |
| `provider/tokens.py` e `client/oidc.py` | Implementam a emissão de tokens no provedor e a comunicação OIDC e validação de tokens no portal. |
| `common/templates/`, `common/views.py` e `common/web.py` | Compartilham o layout, a renderização dos templates e a infraestrutura HTTPS. |

## Executar

Requisitos locais de desenvolvimento com Bash, Python 3.12, OpenSSL e curl. A folha de estilos do Bootstrap é carregada do CDN jsDelivr, com verificação de integridade.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
bash scripts/configurar.sh
```

O script cria `.env` com um segredo aleatório e gera o certificado local com os nomes `localhost` e `127.0.0.1`. Confie em `var/localhost.crt` no navegador ou sistema de desenvolvimento antes de abrir as páginas. O portal e o curl usam esse arquivo para verificar o TLS. Execute os comandos a partir da raiz do projeto.

Abra dois terminais com o ambiente virtual ativado.

```bash
# Terminal do provedor
python -m provider.server
```

```bash
# Terminal do portal
python -m client.server
```

Abra **https://localhost:8443** e selecione **Criar conta no portal**. O formulário fica no provedor. Após criar a conta, selecione **Permitir** para voltar ao portal e criar o registro local. Quem já tem conta pode entrar pelo botão **Entrar**. Também é possível cadastrar uma conta direto em **https://127.0.0.1:8444/registrar** e depois entrar no portal.

O portal provisiona um usuário no primeiro login bem-sucedido e atualiza nome e role em autenticações posteriores. O vínculo é feito por `(oidc_iss, oidc_sub)`, com unicidade composta para permitir valores de `sub` iguais vindos de emissores distintos. `user_name` é um alias único derivado desse par. A interface exibe o alias e o nome completo. O e-mail cadastrado fica marcado como não confirmado, pois o provedor não implementa confirmação por e-mail.

Na página inicial do provedor, **Entrar no provedor** abre a sessão do provedor. Em seguida, **Autorizar acesso ao portal** inicia o fluxo OIDC. Depois do consentimento, o terminal do provedor mostra `POST /token 200`. Para uma demonstração com dados fictícios, inicie o portal com `OIDC_LOG_TOKEN_PARTS=1 python -m client.server` e veja as partes decodificadas do ID Token no terminal do portal.

### Administrador e rotação

```bash
python -m provider.server criar-admin operador "Operador de Teste" operador@example.com
python -m provider.server girar-chave
```

A criação de administrador pede a senha interativamente. O cadastro web atribui o perfil `user`. Para trocar de conta no mesmo navegador, saia do portal e siga o link para encerrar também a sessão do provedor. Use outra janela de navegação privada se quiser manter as duas contas abertas.

O comando de rotação troca a chave ativa sem reiniciar o serviço. A chave pública anterior continua no JWKS durante 960 segundos. O arquivo SQLite do provedor guarda a chave privada ativa e é criado com permissão de leitura e escrita para o proprietário no sistema Unix.

## Variáveis

| Nome | Finalidade |
| --- | --- |
| `AUTH_ISSUER` | URL HTTPS do provedor, idêntica à descoberta e ao claim `iss`. |
| `OIDC_REDIRECT_URI` | URL HTTPS do callback, comparada literalmente. |
| `OIDC_CLIENT_ID` | Identificador OAuth registrado no provedor. |
| `OIDC_CLIENT_SECRET` | Segredo compartilhado de ao menos 32 caracteres para `client_secret_post`. |
| `AUTH_DB`, `APP_DB` | Caminhos dos bancos SQLite independentes. |
| `TLS_CERT`, `TLS_KEY` | Certificado e chave TLS usados pelo processo. |
| `OIDC_CA_FILE` | CA confiável pelo portal. Valor vazio usa as CAs do sistema. |
| `BIND_HOST` | Interface de escuta. Padrão `127.0.0.1`. |
| `OIDC_LOG_TOKEN_PARTS` | `1` registra cabeçalho, payload e assinatura em hexadecimal para demonstração com dados fictícios. Padrão `0`. |

### Decisões do fluxo

- O código dura 60 segundos. A troca e o processamento de reutilização usam uma transação SQLite. O access token tem 900 segundos, é opaco e fica representado por hash no provedor. Quando o mesmo cliente tenta reutilizar o código já consumido, a concessão é revogada e o access token associado deixa de funcionar.
- O JWT RS256 tem 900 segundos. O portal confere `at_hash` e consulta o UserInfo com o access token vinculado antes de criar a sessão, de modo que o par revogado falhe. Sessões locais já abertas seguem o ciclo de vida do portal. O cliente confidencial usa somente o grant `authorization_code`. A resposta não inclui refresh token.
- A sessão do portal tem limite de 30 minutos por inatividade e 8 horas desde o login. Seu cookie contém um identificador aleatório rotacionado no login. A sessão, o vínculo com o usuário e a role consultada em cada acesso ficam no banco.
- O provedor usa bcrypt com custo 12 e limita tentativas de login a cinco por janela de 60 segundos por IP. Credenciais inválidas recebem a mesma mensagem para nomes existentes e inexistentes.

## Verificação e entrega

```bash
python -m unittest discover -s tests -v
bash scripts/colecao-curl.sh basico
```

Os testes automatizados exercitam os handlers e bancos temporários com HTTP em memória. No cenário 02, a fixture declara HS256 para verificar rejeição antes de usar qualquer chave. O curl usa o transporte HTTPS real com os dois processos iniciados.

- [Coleção curl](scripts/colecao-curl.sh)
- [Relatório PDF](docs/relatorio.pdf)

Referências normativas. [OIDC Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html), [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750.html), [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html), [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html), [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html), [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519.html).
