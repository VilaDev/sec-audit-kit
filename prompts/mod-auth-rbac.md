## MÓDULO: AUTENTICAÇÃO, SESSÃO E RBAC

Audite exclusivamente os arquivos de autenticação, middlewares, permissões e papéis:
1. **Deny-by-default:** Todas as rotas protegidas exigem verificação explícita no servidor?
2. **Escalada vertical:** Um usuário comum ou com papel restrito (ex: visitante/leitor) consegue chamar endpoints administrativos ou de gestão?
3. **Sessões e tokens:** Cookies sensíveis usam `HttpOnly`, `Secure` e `SameSite`? Tokens JWT validam algoritmo, assinatura, expiração (`exp`) e emissor (`iss`)?
4. **Recuperação e senha:** Senhas usam hash forte (Argon2id, bcrypt ou scrypt)? Fluxos de reset invalidam tokens após uso?
5. **Trilha de auditoria:** Ações críticas (login falho, mudança de papel, exclusão, acesso negado) geram log sem vazar senhas ou tokens?