# Auditoria de segurança para macOS Ventura

`auditoria_macos.sh` examina o Mac em busca de sinais de comprometimento: tarefas agendadas desconhecidas, comandos maliciosos em arquivos de inicialização, contas suspeitas, programas sem assinatura e configurações de segurança enfraquecidas.

O script não corrige nem apaga nada e não envia dados pela rede. Ele grava apenas:

- o relatório, em texto;
- a base de comparação, somente quando você usa `--salvar-base`;
- arquivos temporários em `/tmp`, removidos ao final.

## Requisitos

- macOS Ventura (13.x). Em outras versões ele roda, mas parte dos testes pode variar.
- Conta de administrador, para usar `sudo`.
- Acesso Total ao Disco para o Terminal (recomendado).

Não é preciso instalar nada: o script usa somente ferramentas que já vêm no macOS.

## Preparação

1. Abra Ajustes do Sistema > Privacidade e Segurança > Acesso Total ao Disco.
2. Ative o Terminal e reabra-o.

Sem essa permissão, o script funciona, mas marca como `PULADO` o que não conseguiu ler. Depois da auditoria, você pode desativá-la.

## Uso

Na pasta onde está o script:

```bash
sudo bash auditoria_macos.sh
```

| Opção | Efeito |
|---|---|
| `--rapido` | Não verifica a assinatura dos aplicativos instalados |
| `--salvar-base` | Grava o estado atual como conhecido, para comparações futuras |
| `--saida PASTA` | Salva o relatório em outra pasta, que já deve existir |
| `--ajuda` | Mostra as opções |

O relatório é salvo na Mesa com o nome `auditoria_macos_DATA_HORA_XXXXXX.txt`. Se a Mesa não estiver disponível, ele vai para a pasta pessoal.

O script também roda sem `sudo`, mas examina só a sua conta e pula os testes que exigem privilégio.

## Base de comparação

O script não tem como saber sozinho o que é desconhecido para você. A base resolve isso:

1. Rode a auditoria e confira o relatório.
2. Investigue o que não reconhecer.
3. Quando estiver tudo certo, rode:

   ```bash
   sudo bash auditoria_macos.sh --salvar-base
   ```

4. Nas próximas execuções, a seção 16 mostra o que surgiu, mudou ou sumiu.

Não salve a base com itens suspeitos pendentes, porque eles passariam a contar como conhecidos. Salvar de novo substitui a base anterior. `--salvar-base` não funciona junto com `--rapido`.

Local da base:

- com `sudo`: `/Library/Application Support/AuditoriaMac/base.txt`
- sem `sudo`: `~/.auditoria_macos/base.txt`

## O que é verificado

| Seção | Conteúdo |
|---|---|
| 1. Sistema | Versão, tempo ligado, permissões disponíveis |
| 2. Proteções do macOS | SIP, volume selado, Gatekeeper, FileVault, firewall, XProtect, atualizações automáticas |
| 3. Usuários e privilégios | Contas com UID 0, ocultas ou em faixa reservada, administradores, root, login automático, convidado, sudoers |
| 4. Crontab e tarefas agendadas | Crontabs dos usuários, `/etc/crontab`, `at`, rotinas periódicas |
| 5. Arquivos do shell | `/etc/profile`, `/etc/zshrc` e outros, comparados com o original do macOS quando há cópia dele no sistema, e os de cada usuário (`~/.profile`, `~/.zsh*`, `~/.bash*` e outros) |
| 6. Itens de inicialização | LaunchAgents, LaunchDaemons e itens em segundo plano |
| 7. Outros mecanismos de persistência | Hooks de login, plug-ins do sistema, PAM, mecanismos antigos |
| 8. Extensões e perfis | Extensões de kernel e de sistema, perfis de configuração, MDM |
| 9. Processos | Assinatura, local de execução e linha de comando |
| 10. Rede | Portas abertas, conexões, compartilhamentos, `/etc/hosts`, DNS, proxy, certificados raiz |
| 11. SSH | Configuração, chaves autorizadas, opções de risco, scripts de login (`~/.ssh/rc` e `/etc/ssh/sshrc`) |
| 12. Arquivos suspeitos | Executáveis em pastas temporárias, SUID/SGID, vestígios de malwares conhecidos, histórico do Terminal |
| 13. Privacidade (TCC) | Quem tem acesso a tela, teclado, câmera, microfone e disco |
| 14. Navegadores | Extensões do Chrome, Edge, Brave, Chromium e Vivaldi, e políticas impostas |
| 15. Aplicativos | Assinatura digital |
| 16. Comparação | Diferenças em relação à base |

## Como interpretar

| Nível | Significado |
|---|---|
| `ALERTA` | Investigue primeiro |
| `ATENCAO` | Confirme se você reconhece |
| `INFO` | Informação para conferência |
| `OK` | Teste sem problema encontrado |
| `PULADO` | Não foi verificado, portanto não conte como limpo |

Homebrew, Python, Docker e ferramentas de desenvolvimento costumam aparecer como `ATENCAO` sem ser problema, porque muitos de seus programas não têm autor identificado na assinatura.

### Códigos de saída

| Código | Significado |
|---|---|
| 0 | Nada relevante |
| 1 | Há itens de atenção |
| 2 | Há alertas |
| 3 | Erro de uso ou sistema incompatível |

## Se aparecer um alerta

1. Não apague nada de imediato. Anote o caminho do arquivo e guarde o relatório.
2. Verifique se o item pertence a um programa que você instalou.
3. Consulte a assinatura do arquivo:

   ```bash
   codesign -dvv "/caminho/do/arquivo"
   ```

4. Se a suspeita continuar, desconecte o Mac da rede e procure ajuda especializada.
5. Troque as senhas importantes usando outro aparelho.

## Privacidade do relatório

O relatório pode conter nomes de contas, endereços de rede, programas instalados e comandos do histórico do Terminal, inclusive senhas digitadas neles. Revise o conteúdo antes de compartilhar.

## Limitações

- Não substitui um antivírus. A lista de malwares conhecidos é curta.
- Um item listado não é prova de infecção, e um resultado limpo não garante que o Mac está seguro.
- Um invasor com controle total do sistema pode esconder rastros ou alterar a base.
- As extensões do Safari e do Firefox não são listadas.
- Foi testado em Linux, com os comandos do macOS simulados. Ainda falta validar em um Mac com Ventura e no bash 3.2, a versão que vem no macOS.

## Remoção

Apague o script e os relatórios. Se você salvou uma base, apague também a pasta `AuditoriaMac`, em `/Library/Application Support`, ou a pasta oculta `.auditoria_macos`, na sua pasta pessoal.
