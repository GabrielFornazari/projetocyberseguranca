# Avaliação A1/3 · Cyber Security

**OAuth 2.0 e OpenID Connect com PKCE · Opção 1**

Universidade do Oeste de Santa Catarina · Engenharia de Computação

Professor Odemir Moreira da Mata Junior

Acadêmicos: Fernando Brandalise, Gabriel Fornazari, Victor Luckmann

## Introdução

Este trabalho implementa a Opção 1 da avaliação, com um provedor de identidade próprio e uma aplicação web que confia nesse provedor. Os dois serviços são escritos em Python, executam em processos HTTPS separados e usam bancos SQLite independentes. O objetivo é demonstrar como uma aplicação pode confirmar a identidade de uma pessoa sem receber sua senha e aplicar permissões de acesso depois do login.

### Provedor de identidade

O provedor roda em `https://127.0.0.1:8444`. É onde a pessoa cria a conta, digita a senha e decide se autoriza o compartilhamento dos dados solicitados. O provedor armazena o hash da senha e mantém sua própria sessão. Após o consentimento, emite um código de autorização. Quando o portal apresenta esse código em `/token`, o provedor o valida e emite um ID Token assinado e um access token. Também publica a chave pública em `/jwks.json` e oferece os dados autorizados em `/userinfo`.

### Portal cliente

O portal roda em `https://localhost:8443` e tem interface clara. Ele é a aplicação que a pessoa acessa para entrar, consultar a conta e, quando tem perfil de administrador, abrir `/admin`. Ao clicar em **Entrar**, o navegador vai ao provedor. No retorno, o portal recebe um código temporário e o troca por tokens diretamente com o provedor. Depois de verificar o ID Token e conferir a identidade em `/userinfo`, o portal vincula a pessoa à conta local por `iss` e `sub` e cria sua própria sessão.

### Como os protocolos se complementam

O OAuth 2.0 define a troca do código por um access token, usado para consultar `/userinfo`. O OpenID Connect acrescenta o ID Token assinado, que o portal verifica para saber quem entrou. O PKCE vincula a troca do código à tentativa iniciada pelo portal. O consentimento determina quais dados o provedor pode compartilhar. A `role` determina quais páginas a pessoa pode acessar dentro do portal.

## Fluxo de autenticação e provisionamento

Para cada tentativa, o portal gera `state`, `nonce` e `code_verifier` com 256 bits de aleatoriedade por valor. O provedor vincula o código emitido ao cliente, ao usuário e ao desafio PKCE. O portal confere o `state` antes da troca, verifica o `nonce` no ID Token e só cria a sessão depois de confirmar o mesmo `sub` no UserInfo.

```mermaid
sequenceDiagram
    actor N as Navegador
    participant P as Portal
    participant I as Provedor

    N->>P: Entrar ou cadastrar-se
    P->>I: Consultar metadados de descoberta
    P-->>N: 302 para /authorize
    N->>I: /authorize com PKCE S256, state e nonce
    N->>I: Login ou cadastro e consentimento
    I-->>N: 302 para /callback com code e state
    N->>P: GET /callback com code e state
    Note over P: Confere state antes da troca
    P->>I: POST /token com code e verifier
    I-->>P: ID Token e access token
    P->>I: Consulta JWKS e UserInfo
    I-->>P: Chave pública e dados autorizados
    Note over P: Valida a identidade e cria a sessão no SQLite
    P-->>N: Cookie de sessão e acesso a /conta
```

## ID Token observado no teste integrado

### Cabeçalho

```json
{
  "alg": "RS256",
  "typ": "JWT",
  "kid": "p6dMel78qr_Y10XGZspPuQ"
}
```

### Payload

```json
{
  "sub": "ystzjIZW6OxLfOHAts1agXljqKaoafdOtkniFEq1iQQ",
  "name": "Beatriz Teste",
  "email": "beatriz@example.com",
  "email_verified": false,
  "iss": "https://127.0.0.1:8444",
  "aud": "app-cybersecurity-33506",
  "azp": "app-cybersecurity-33506",
  "exp": 1795647707,
  "iat": 1795646807,
  "nonce": "zBhKa9jbNA4iHelmlf9WroOlRTCflO2b_oy9-qit82g",
  "role": "user",
  "at_hash": "C_7pRkclo-sLkZsYYhKGfg"
}
```

### Assinatura decodificada em hexadecimal

```text
043f5d7ab04108ae87989a4aa39aa4d1c64721762e6cefb4ada3bbb6f7fbce25
4878bfbffcd1d858fb0ef8019f8ec4860474538f7915655f64b82a81a7f73fa0
662968ec8784586355bd4d8e2d35ac401b11a34bd9ebb8fc68223605975bfd0a
d3df7feed15c11f06ccffff7ad2c38000de0beda20b7e10ab87eb45e40f8a8f3
682ba05348402b7cd6057e9ad09eeff706fce16586d33544215db6968e7f87e4
47e12b74c46f34ffc5c711982ae31ee8fc9adf7bc115b78187d50363fd7a40f9
a54af0acb3cec22339ed28eb5598254ee72a5f619dbe0b1b0204c648a33ab3e5
691d41ebfa23f7ac362a816aea815b0effae97d0cbf669bd6a164f1beb10e1fb
```

## Checklist do item 4.3

| Item | Verificação | Evidência |
| --- | --- | --- |
| 1 | Assinatura e kid | JWT do provedor validado pelo JWKS. Cenário 12 e teste extra de kid. |
| 2 | Lista fixa de algoritmos | RS256 aceito. Cenários 01 e 02 rejeitados antes da escolha de chave. |
| 3 | Emissor | iss coincide com a descoberta. Cenário 04 rejeita outro emissor. |
| 4 | Audiência | aud inclui o portal. Cenário 03 rejeita outro cliente. |
| 5 | Parte autorizada | Teste extra aceita azp correto e rejeita azp errado ou ausente com aud múltiplo. |
| 6 | Expiração | exp precisa estar no futuro, sem margem. Cenário 05 rejeita token vencido. |
| 7 | Instante de emissão | Tolerância de 30 s em iat. Cenário 06 rejeita emissão futura em 360 s. |
| 8 | Nonce | Comparação com o valor do fluxo consumido. Cenário 07 rejeita diferença. |
| 9 | Vínculo local | Cenário 13 confirma par (iss, sub) e ID SQLite igual a 1. |
| 10 | Identidade no UserInfo | Antes da sessão, a suíte confirma sub igual no ID Token e no UserInfo. |

## Testes negativos do item 5

| Caso | Resultado registrado |
| --- | --- |
| 01 | política de algoritmo rejeitou none antes de usar qualquer chave |
| 02 | política de algoritmo rejeitou HS256 antes de usar qualquer chave |
| 03 | claim aud rejeitado em fixture RS256 |
| 04 | claim iss rejeitado em fixture RS256 |
| 05 | claim exp rejeitado em fixture RS256 |
| 06 | claim iat rejeitado em fixture RS256 |
| 07 | claim nonce rejeitado em fixture RS256 |
| 08 | state divergente ou ausente: 400 e zero chamadas ao token endpoint |
| 09 | segunda troca: 400 invalid_grant; access token associado: 401 |
| 10 | verifier incorreto: 400 invalid_grant |
| 11 | barra, query e subcaminho extras: 400 sem redirecionamento |
| 12 | assinatura alterada em um byte rejeitada |
| 13 | cadastro local id=1, vínculo (iss, sub); /admin: 403 |
| 14 | sem token e token expirado: 401, WWW-Authenticate: Bearer |
| 15 | cinco falhas 401; sexta tentativa 429 |

O caso 02 cobre a política para um cabeçalho HS256 sem produzir reassinatura. A suíte usa requisições HTTP em memória e SQLite temporário. O certificado local foi verificado com OpenSSL. A execução do navegador depende de um ambiente que permita escutar portas locais.

## Escolhas técnicas

- **RSA e RS256.** RSA de 2048 bits. O provedor assina com a chave privada e publica as chaves públicas por kid. A rotação mantém a chave anterior por 960 s, cobrindo o tempo máximo de vida do JWT com margem.
- **PKCE e senha.** S256 vincula o código ao verifier do portal. O bcrypt com salt e custo 12 aumenta o custo de cada tentativa de verificação de senha.
- **Códigos e tokens.** O código dura 60 s e pode ser consumido uma vez. Os tokens duram 900 s para limitar a janela de uso. O claim at_hash vincula o ID Token à credencial usada no UserInfo. Revogar a concessão impede validar o par durante o callback. Sessões locais existentes são independentes.
- **Sessão.** O portal usa 30 minutos de inatividade e 8 horas de duração absoluta, com identificador aleatório rotacionado a cada login. Cada acesso protegido relê a role local. O logout invalida a sessão no banco.

[OIDC Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) · [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html) · [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) · [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html)
