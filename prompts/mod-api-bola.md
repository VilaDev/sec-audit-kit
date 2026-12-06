## MÓDULO: APIs, BOLA/IDOR E ISOLAMENTO

Audite rotas de API, controllers, queries ao banco/ORM e schemas de entrada:
1. **BOLA/IDOR (Prioridade máxima):** Ao buscar, editar ou excluir um registro por `id`, a query filtra também pelo `user_id` ou `tenant_id` da sessão autenticada no servidor?
2. **Confiança cega no cliente:** O backend aceita `user_id`, `role`, `tenant_id`, `price` ou `status` vindos diretamente do body/query do navegador? (Mass assignment / over-posting).
3. **Vazamento de campos:** As respostas da API retornam objetos inteiros do banco (incluindo hashes, tokens ou dados internos) em vez de filtrar os campos permitidos?
4. **Consumo e limites:** Listagens, buscas, uploads e chamadas a APIs externas/IA possuem limite de paginação, tamanho de arquivo e rate limiting?