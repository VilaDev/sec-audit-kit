## MÓDULO: LÓGICA DE NEGÓCIO, ESTADOS E INTEGRIDADE

Audite a camada de serviços, transações de banco, uploads e fluxos críticos:
1. **Máquina de estados:** É possível pular etapas obrigatórias chamando um endpoint diretamente fora de ordem ou repetir uma ação irreversível (falta de idempotência)?
2. **Concorrência (Race Conditions):** Operações críticas (contadores, saldos, prazos, numeração sequencial) usam transações/locks atômicos no banco?
3. **Upload e arquivos:** Uploads validam extensão, tipo real (magic bytes), limite de tamanho e salvam fora da pasta pública executável?
4. **Fail-closed:** Se um serviço externo, cache ou verificação de permissão falhar por erro/timeout, o sistema bloqueia o acesso com segurança em vez de liberar por padrão?