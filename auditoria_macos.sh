#!/bin/bash
#
# auditoria_macos.sh
# Verificação de segurança para macOS Ventura (13.x).
#
# Somente leitura: não apaga, não corrige, não envia nada pela rede.
# Grava apenas o relatório e, se você pedir, uma base de comparação.
#
# Uso:
#   sudo bash auditoria_macos.sh                verificação completa
#   sudo bash auditoria_macos.sh --rapido       pula a assinatura de /Applications
#   sudo bash auditoria_macos.sh --salvar-base  grava o estado atual como conhecido
#   sudo bash auditoria_macos.sh --saida PASTA  escolhe onde salvar o relatório
#
# Código de saída: 0 nada relevante, 1 itens de atenção, 2 alertas, 3 erro de uso.

# Usa apenas ferramentas do sistema, ignorando PATH e bibliotecas injetadas.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
unset DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH BASH_ENV ENV CDPATH
export LC_ALL=C
IFS=$' \t\n'
umask 077

RAPIDO=0
SALVAR_BASE=0
SAIDA=""

ajuda() { sed -n '3,15s/^# \{0,1\}//p' "$0"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --rapido) RAPIDO=1 ;;
    --salvar-base) SALVAR_BASE=1 ;;
    --saida)
      shift
      SAIDA="$1"
      [ -d "$SAIDA" ] || { echo "Pasta de saída inexistente: $SAIDA" >&2; exit 3; }
      ;;
    -h|--ajuda|--help) ajuda; exit 0 ;;
    *) echo "Opção desconhecida: $1 (use --ajuda)" >&2; exit 3 ;;
  esac
  shift
done

if [ "$(uname -s)" != "Darwin" ]; then
  echo "Este script foi feito para macOS." >&2
  exit 3
fi

# ------------------------------------------------------------------
# Preparação
# ------------------------------------------------------------------

RAIZ=0
[ "$(id -u)" -eq 0 ] && RAIZ=1

if [ $RAIZ -eq 1 ] && [ -n "$SUDO_USER" ]; then
  USUARIO="$SUDO_USER"
else
  USUARIO="$(id -un)"
fi

# Lê a pasta pessoal de um usuário (o dscl quebra a linha se houver espaço).
pasta_de() {
  dscl . -read "/Users/$1" NFSHomeDirectory 2>/dev/null </dev/null |
    sed 's/^NFSHomeDirectory:[[:space:]]*//; s/^[[:space:]]*//' | awk 'NF {print; exit}'
}

CASA="$(pasta_de "$USUARIO")"
[ -d "$CASA" ] || CASA="$HOME"

if [ -z "$SAIDA" ]; then
  SAIDA="$CASA/Desktop"
  [ -d "$SAIDA" ] && [ -w "$SAIDA" ] || SAIDA="$CASA"
fi

TMPD="$(mktemp -d /tmp/auditoria.XXXXXXXX)" || exit 3
trap 'rm -rf "$TMPD"' EXIT
trap 'exit 130' INT TERM

# mktemp cria um arquivo novo, sem seguir links simbólicos plantados.
REL="$(mktemp "$SAIDA/auditoria_macos_$(date +%Y%m%d_%H%M%S)_XXXXXX")" || {
  echo "Não consegui criar o relatório em $SAIDA" >&2
  exit 3
}
if mv -n "$REL" "$REL.txt" 2>/dev/null && [ -f "$REL.txt" ]; then REL="$REL.txt"; fi

if [ $RAIZ -eq 1 ]; then
  PASTA_BASE="/Library/Application Support/AuditoriaMac"
else
  PASTA_BASE="$CASA/.auditoria_macos"
fi
BASE="$PASTA_BASE/base.txt"

INVENTARIO="$TMPD/inventario"
RESUMO="$TMPD/resumo"
: > "$INVENTARIO"
: > "$RESUMO"

N_ALERTA=0
N_ATENCAO=0
N_PULADO=0
SECAO=""

if [ -t 1 ]; then
  VERM=$'\033[1;31m'; AMAR=$'\033[1;33m'; VERD=$'\033[0;32m'
  CIAN=$'\033[0;36m'; NEG=$'\033[1m'; FIM=$'\033[0m'
else
  VERM=""; AMAR=""; VERD=""; CIAN=""; NEG=""; FIM=""
fi

# Remove caracteres de controle, para que um arquivo malicioso não consiga
# manipular o terminal ou esconder texto no relatório.
limpar() { printf '%s' "$1" | tr '\n\t' '  ' | tr -d '\000-\037\177' | cut -c1-400; }

linha() { printf '%s\n' "$1"; printf '%s\n' "$1" >> "$REL"; }

secao() {
  SECAO="$1"
  printf '\n%s== %s ==%s\n' "$NEG" "$1" "$FIM"
  printf '\n== %s ==\n' "$1" >> "$REL"
}

# reg NIVEL "mensagem"
reg() {
  local nivel="$1" msg cor=""
  msg="$(limpar "$2")"
  case "$nivel" in
    ALERTA)  cor="$VERM"; N_ALERTA=$((N_ALERTA + 1)) ;;
    ATENCAO) cor="$AMAR"; N_ATENCAO=$((N_ATENCAO + 1)) ;;
    PULADO)  cor="$CIAN"; N_PULADO=$((N_PULADO + 1)) ;;
    OK)      cor="$VERD" ;;
  esac
  printf '%s[%-7s]%s %s\n' "$cor" "$nivel" "$FIM" "$msg"
  printf '[%-7s] %s\n' "$nivel" "$msg" >> "$REL"
  case "$nivel" in
    ALERTA|ATENCAO|PULADO) printf '%s|%s: %s\n' "$nivel" "$SECAO" "$msg" >> "$RESUMO" ;;
  esac
}

det() { linha "            $(limpar "$1")"; }

# Registra um item no inventário usado pela base de comparação.
inv() { printf '%s\n' "$(limpar "$1")" >> "$INVENTARIO"; }

hash_de() { shasum -a 256 "$1" 2>/dev/null </dev/null | awk '{print $1}'; }
info_arq() { stat -f 'dono %Su, permissão %Lp, modificado em %Sm' "$1" 2>/dev/null; }

# Executa um comando com tempo limite (o macOS não traz o comando timeout).
limite() {
  local seg="$1"
  shift
  perl -e 'alarm shift; exec @ARGV or exit 127' "$seg" "$@" </dev/null
}

# ------------------------------------------------------------------
# Padrões suspeitos
# ------------------------------------------------------------------

SHELLS='([^[:space:]]*/)?(env[[:space:]]+)?((ba|z|k|da|c|tc)?sh|python[0-9.]*|perl|ruby|osascript)([[:space:];"&)]|$)'

FORTE="(curl|wget)[^|]*\\|[[:space:]]*(sudo[[:space:]]+)?$SHELLS"
FORTE="$FORTE|(sh|eval|source|python[0-9.]*|perl|osascript)[[:space:]].*(\\\$\\(|\`|<\\()[[:space:]]*([^[:space:]]*/)?(curl|wget)[[:space:]]"
FORTE="$FORTE|/dev/(tcp|udp)/"
FORTE="$FORTE|base64[[:space:]]+(-d|-di|--decode)[^|]*\\|[[:space:]]*(sudo[[:space:]]+)?$SHELLS"
FORTE="$FORTE|eval[[:space:]].*base64"
FORTE="$FORTE|(^|[[:space:];|&/])(nc|ncat|netcat)[[:space:]].*-[a-z]*[ec][[:space:]]+[^[:space:]]*sh"
FORTE="$FORTE|mkfifo.*(nc|sh)[[:space:]]"
FORTE="$FORTE|DYLD_INSERT_LIBRARIES"
FORTE="$FORTE|socket\\.socket|pty\\.spawn|TCPSocket|IO::Socket"
FORTE="$FORTE|spctl[[:space:]]+--(master|global)-disable|csrutil[[:space:]]+disable"
FORTE="$FORTE|dscl[[:space:]].*-passwd|security[[:space:]]+(dump-keychain|unlock-keychain)"
FORTE="$FORTE|display dialog.*hidden answer"

FRACO="base64[[:space:]]+(-d|-di|--decode)|xxd[[:space:]]+-r|openssl[[:space:]]+enc"
FRACO="$FRACO|(python[0-9.]*[[:space:]]+-c|perl[[:space:]]+-e|ruby[[:space:]]+-e|osascript)([[:space:]]|$)"
FRACO="$FRACO|(^|[[:space:]\"=;|&(/])(curl|wget)[[:space:]]"
FRACO="$FRACO|(^|[[:space:]\"=:])(/private)?(/var)?/tmp/|/Users/Shared/"
FRACO="$FRACO|xattr[[:space:]]+(-[a-z]*c|-[a-z]*d.*quarantine)|chflags[[:space:]]+hidden"
FRACO="$FRACO|launchctl[[:space:]]+(load|bootstrap|submit)|nohup[[:space:]]"
FRACO="$FRACO|alias[[:space:]]+(sudo|su|ssh|security|login|passwd|ls|ps)=.*(/|curl|;)"
FRACO="$FRACO|https?://[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+"
FRACO="$FRACO|[A-Za-z0-9+/]{200,}"

INTERPRETES='^(sh|bash|zsh|dash|ksh|csh|tcsh|python[0-9.]*|perl[0-9.]*|ruby|osascript|php|node|env|nc|curl|open)$'

# Locais onde programas legítimos raramente ficam instalados.
local_suspeito() {
  case "$1" in
    /tmp/*|/private/tmp/*|/var/tmp/*|/private/var/tmp/*|/Users/Shared/*|/dev/*|/Volumes/*) return 0 ;;
    */.Trash/*) return 0 ;;
  esac
  return 1
}

# classifica TEXTO: devolve 2 (forte), 1 (fraco) ou 0
classifica() {
  if printf '%s\n' "$1" | grep -Eiq -e "$FORTE"; then return 2; fi
  if printf '%s\n' "$1" | grep -Eiq -e "$FRACO"; then return 1; fi
  return 0
}

# Procura padrões num arquivo de texto, ignorando comentários.
# Devolve 0 se encontrou algo e 1 se não encontrou.
checar_texto() {
  local arq="$1" achados l r achou=1
  if [ ! -r "$arq" ]; then
    reg PULADO "Sem permissão para ler $arq"
    return 0
  fi
  achados="$(grep -nEia -e "$FORTE" -e "$FRACO" "$arq" 2>/dev/null |
    grep -Ev '^[0-9]+:[[:space:]]*#' | head -n 40)"
  while IFS= read -r l; do
    [ -n "$l" ] || continue
    achou=0
    classifica "${l#*:}"
    r=$?
    if [ $r -eq 2 ]; then
      reg ALERTA "Comando com padrão malicioso em $arq, linha $l"
    else
      reg ATENCAO "Comando a conferir em $arq, linha $l"
    fi
  done <<< "$achados"
  return $achou
}

# Avalia a assinatura digital. Resultado nas variáveis SIG_TIPO e SIG_TXT.
assinatura() {
  local dados autor
  SIG_TIPO="nenhuma"
  SIG_TXT="sem assinatura"
  dados="$(codesign -dvv "$1" 2>&1 </dev/null)"
  case "$dados" in
    *"not signed at all"*) return ;;
  esac
  if codesign -v -R="anchor apple" "$1" >/dev/null 2>&1 </dev/null; then
    SIG_TIPO="apple"; SIG_TXT="assinado pela Apple"
    return
  fi
  if ! codesign -v "$1" >/dev/null 2>&1 </dev/null; then
    SIG_TIPO="invalida"; SIG_TXT="assinatura inválida ou arquivo alterado"
    return
  fi
  case "$dados" in
    *"Signature=adhoc"*) SIG_TIPO="adhoc"; SIG_TXT="assinatura ad hoc, sem autor identificado"; return ;;
  esac
  autor="$(printf '%s\n' "$dados" | sed -n 's/^Authority=//p' | head -n 1)"
  if codesign -v -R="anchor apple generic" "$1" >/dev/null 2>&1 </dev/null; then
    SIG_TIPO="desenvolvedor"; SIG_TXT="assinado por ${autor:-desenvolvedor não informado}"
  else
    SIG_TIPO="adhoc"; SIG_TXT="certificado não emitido pela Apple: ${autor:-desconhecido}"
  fi
}

# Compara um arquivo de /etc com a cópia original no volume selado do sistema.
MODELO="/System/Library/Templates/Data/private/etc"
comparar_original() {
  local arq="$1" rel orig novas l r
  [ -e "$arq" ] || return
  rel="${arq#/private}"; rel="${rel#/etc/}"
  orig="$MODELO/$rel"
  if [ ! -r "$arq" ]; then
    reg PULADO "Sem permissão para ler $arq"
    return
  fi
  inv "arquivo|$arq|$(hash_de "$arq")"
  if [ ! -f "$orig" ] && [ "$rel" = "profile" ]; then
    orig="$TMPD/profile_padrao"
    cat > "$orig" <<'PADRAO'
# System-wide .profile for sh(1)

if [ -x /usr/libexec/path_helper ]; then
	eval `/usr/libexec/path_helper -s`
fi

if [ "${BASH-no}" != "no" ]; then
	[ -r /etc/bashrc ] && . /etc/bashrc
fi
PADRAO
  fi
  if [ ! -f "$orig" ]; then
    if checar_texto "$arq"; then :; else
      reg INFO "$arq: sem original para comparar, nenhum padrão suspeito ($(info_arq "$arq"))"
    fi
    return
  fi
  if cmp -s "$orig" "$arq"; then
    reg OK "$arq está idêntico ao original do macOS"
    return
  fi
  novas="$(diff "$orig" "$arq" 2>/dev/null | sed -n 's/^> //p' |
    grep -Ev '^[[:space:]]*(#.*)?$' | head -n 60)"
  if [ -z "$novas" ]; then
    reg INFO "$arq difere do original só por linhas removidas, vazias ou comentários"
    return
  fi
  reg ATENCAO "$arq foi alterado em relação ao original ($(info_arq "$arq")). Linhas acrescentadas:"
  while IFS= read -r l; do
    classifica "$l"
    r=$?
    if [ $r -eq 2 ]; then
      reg ALERTA "Comando com padrão malicioso em $arq: $l"
    else
      det "$l"
    fi
  done <<< "$novas"
}

# ------------------------------------------------------------------
# Lista de contas e pastas pessoais
# ------------------------------------------------------------------

LISTA_UID="$(dscl . -list /Users UniqueID 2>/dev/null </dev/null)"
CONTAS="$(printf '%s\n' "$LISTA_UID" | awk '$2 >= 500 {print $1}')"

ALVOS="$USUARIO"
if [ $RAIZ -eq 1 ]; then
  ALVOS="$(printf '%s\nroot\n' "$CONTAS" | awk 'NF && !v[$0]++')"
fi

CASAS=""
while IFS= read -r u; do
  [ -n "$u" ] || continue
  h="$(pasta_de "$u")"
  [ -d "$h" ] && [ "$h" != "/" ] && CASAS="$CASAS$h"$'\n'
done <<< "$ALVOS"

# ------------------------------------------------------------------
linha "Auditoria de segurança do macOS"
linha "Data: $(date '+%d/%m/%Y %H:%M:%S')"
linha "Relatório: $REL"

secao "1. Sistema"
VERSAO="$(sw_vers -productVersion 2>/dev/null)"
reg INFO "macOS $VERSAO ($(sw_vers -buildVersion 2>/dev/null)), $(uname -m), computador $(scutil --get ComputerName 2>/dev/null)"
case "$VERSAO" in
  13|13.*) ;;
  *) reg INFO "O script foi escrito para o Ventura (13.x). Em outra versão, parte dos testes pode variar." ;;
esac
reg INFO "Ligado desde: $(sysctl -n kern.boottime 2>/dev/null | sed 's/.*} //')"
if [ $RAIZ -eq 0 ]; then
  reg PULADO "Executado sem sudo: outras contas, sudoers, TCC e perfis ficam incompletos"
fi
ACESSO_TOTAL=1
if ! head -c 1 "/Library/Application Support/com.apple.TCC/TCC.db" >/dev/null 2>&1; then
  ACESSO_TOTAL=0
  reg PULADO "O Terminal não tem Acesso Total ao Disco: algumas pastas não puderam ser lidas"
fi

# ------------------------------------------------------------------
secao "2. Proteções do macOS"
S="$(csrutil status 2>/dev/null)"
case "$S" in
  *"status: enabled"*) reg OK "SIP (proteção de integridade do sistema) ativo" ;;
  *) reg ALERTA "SIP não está totalmente ativo: ${S:-estado desconhecido}" ;;
esac
S="$(csrutil authenticated-root status 2>/dev/null)"
case "$S" in
  *enabled*) reg OK "Volume do sistema selado" ;;
  *) reg ALERTA "Volume do sistema sem selo de autenticidade: ${S:-estado desconhecido}" ;;
esac
S="$(spctl --status 2>&1)"
case "$S" in
  *"assessments enabled"*) reg OK "Gatekeeper ativo" ;;
  *) reg ALERTA "Gatekeeper desativado: $S" ;;
esac
S="$(fdesetup status 2>/dev/null)"
case "$S" in
  *"FileVault is On"*) reg OK "FileVault ativo (disco criptografado)" ;;
  *) reg ATENCAO "FileVault não está ativo: ${S:-estado desconhecido}" ;;
esac
S="$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null)"
case "$S" in
  *enabled*) reg OK "Firewall ativo" ;;
  *) reg ATENCAO "Firewall desativado" ;;
esac
XP="$(defaults read /Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist CFBundleShortVersionString 2>/dev/null)"
reg INFO "Versão do XProtect: ${XP:-não identificada}"
for chave in AutomaticCheckEnabled ConfigDataInstall CriticalUpdateInstall; do
  if [ "$(defaults read /Library/Preferences/com.apple.SoftwareUpdate $chave 2>/dev/null)" = "0" ]; then
    reg ATENCAO "Atualização automática de segurança desligada ($chave = 0)"
  fi
done

# ------------------------------------------------------------------
secao "3. Usuários e privilégios"
if [ -z "$LISTA_UID" ]; then
  reg PULADO "Não foi possível listar as contas com o dscl"
fi

while read -r u id_u; do
  [ -n "$u" ] || continue
  inv "usuario|$u|$id_u"
  if [ "$id_u" = "0" ] && [ "$u" != "root" ]; then
    reg ALERTA "Conta $u tem UID 0 (poder de root)"
  elif [ "$id_u" -lt 500 ] 2>/dev/null; then
    case "$u" in
      _*|root|daemon|nobody) ;;
      *) reg ALERTA "Conta $u usa UID $id_u, faixa reservada ao sistema, e não aparece na tela de login" ;;
    esac
  fi
done <<< "$LISTA_UID"

DUP="$(printf '%s\n' "$LISTA_UID" | awk 'NF {print $2}' | sort | uniq -d | tr '\n' ' ')"
[ -n "$DUP" ] && reg ATENCAO "Há contas diferentes com o mesmo UID: $DUP"

ADMINS="$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed 's/^GroupMembership:[[:space:]]*//')"
reg INFO "Contas de pessoas neste Mac (confira se reconhece todas):"
while IFS= read -r u; do
  [ -n "$u" ] || continue
  tipo="padrão"
  case " $ADMINS " in *" $u "*) tipo="ADMINISTRADOR" ;; esac
  nome="$(dscl . -read "/Users/$u" RealName 2>/dev/null </dev/null | sed 's/^RealName:[[:space:]]*//; s/^[[:space:]]*//' | awk 'NF {print; exit}')"
  criado="$(dscl . -readpl "/Users/$u" accountPolicyData creationTime 2>/dev/null </dev/null |
    sed -n 's/.*creationTime: *\([0-9]*\).*/\1/p')"
  [ -n "$criado" ] && criado=", criada em $(date -r "$criado" '+%d/%m/%Y' 2>/dev/null)"
  det "$u ($nome), $tipo, pasta $(pasta_de "$u")$criado"
done <<< "$CONTAS"

for a in $ADMINS; do
  inv "admin|$a"
  if ! printf '%s\n' "$LISTA_UID" | awk '{print $1}' | grep -qxF -e "$a"; then
    reg ATENCAO "O grupo admin contém a conta $a, que não existe localmente"
  fi
done

OCULTAS="$(dscl . -list /Users IsHidden 2>/dev/null </dev/null | awk '$2 == 1 || toupper($2) == "YES" {print $1}')"
while IFS= read -r u; do
  [ -n "$u" ] || continue
  case "$u" in
    _*) ;;
    *) reg ALERTA "Conta $u está marcada como oculta" ;;
  esac
done <<< "$OCULTAS"

SERV="$(dscl . -list /Users UserShell 2>/dev/null </dev/null |
  awk '$1 ~ /^_/ && $1 != "_mbsetupuser" && $1 != "_uucp" && $2 !~ /(false|nologin)$/ {print $1, $2}')"
while IFS= read -r l; do
  [ -n "$l" ] && reg ATENCAO "Conta de serviço com shell de login: $l"
done <<< "$SERV"

if dscl . -read /Users/root AuthenticationAuthority 2>/dev/null | grep -q 'AuthenticationAuthority'; then
  reg ATENCAO "O login direto como root está habilitado"
else
  reg OK "Login direto como root desabilitado"
fi
AUTO="$(defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser 2>/dev/null)"
[ -n "$AUTO" ] && reg ATENCAO "Login automático ativo para a conta $AUTO"
[ "$(defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled 2>/dev/null)" = "1" ] &&
  reg ATENCAO "Conta de convidado habilitada"

if [ $RAIZ -eq 1 ]; then
  comparar_original /etc/sudoers
  for f in /etc/sudoers /etc/sudoers.d/*; do
    [ -f "$f" ] || continue
    if [ "$f" != "/etc/sudoers" ]; then
      reg ATENCAO "Regra extra de sudo: $f ($(info_arq "$f"))"
      inv "sudoers|$f|$(hash_de "$f")"
    fi
    N="$(grep -Ev '^[[:space:]]*#' "$f" | grep -E 'NOPASSWD|!authenticate')"
    while IFS= read -r l; do
      [ -n "$l" ] && reg ALERTA "Sudo sem senha em $f: $l"
    done <<< "$N"
  done
else
  reg PULADO "sudoers só pode ser lido com sudo"
fi

reg INFO "Últimos logins registrados:"
ULT="$(last 2>/dev/null | head -n 10)"
while IFS= read -r l; do [ -n "$l" ] && det "$l"; done <<< "$ULT"

# ------------------------------------------------------------------
secao "4. Crontab e tarefas agendadas"
ACHOU_CRON=0

# analisar_cron "origem" "conteúdo"
analisar_cron() {
  local origem="$1" l r
  while IFS= read -r l; do
    printf '%s\n' "$l" | grep -Eq '^[[:space:]]*(#|$)' && continue
    ACHOU_CRON=1
    inv "cron|$origem|$l"
    if printf '%s\n' "$l" | grep -Eq '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*='; then
      reg INFO "Variável no cron ($origem): $l"
      continue
    fi
    classifica "$l"
    r=$?
    if [ $r -eq 2 ]; then
      reg ALERTA "Entrada de cron com padrão malicioso ($origem): $l"
    elif [ $r -eq 1 ]; then
      reg ALERTA "Entrada de cron com comando suspeito ($origem): $l"
    else
      reg ATENCAO "Entrada de cron, o macOS não cria nenhuma por padrão ($origem): $l"
    fi
  done <<< "$2"
}

if [ $RAIZ -eq 1 ]; then
  while IFS= read -r u; do
    [ -n "$u" ] || continue
    C="$(crontab -l -u "$u" 2>/dev/null </dev/null)"
    [ -n "$C" ] && analisar_cron "usuário $u" "$C"
  done <<< "$ALVOS"
  # Crontabs de contas de serviço ou de contas que já não existem.
  if ls /private/var/at/tabs >/dev/null 2>&1; then
    for f in /private/var/at/tabs/*; do
      [ -f "$f" ] || continue
      d="$(basename "$f")"
      printf '%s\n' "$ALVOS" | grep -qxF -e "$d" && continue
      reg ALERTA "Crontab de conta de serviço ou inexistente: $f"
      analisar_cron "$f" "$(cat "$f" 2>/dev/null)"
    done
  else
    reg PULADO "Não foi possível listar /private/var/at/tabs"
  fi
else
  C="$(crontab -l 2>/dev/null </dev/null)"
  [ -n "$C" ] && analisar_cron "usuário $USUARIO" "$C"
fi
if [ -f /etc/crontab ]; then
  reg ATENCAO "Existe /etc/crontab, que não vem no macOS ($(info_arq /etc/crontab))"
  analisar_cron "/etc/crontab" "$(cat /etc/crontab 2>/dev/null)"
fi
[ $ACHOU_CRON -eq 0 ] && reg OK "Nenhuma entrada de cron nas contas verificadas"

AT="$(atq 2>/dev/null </dev/null)"
[ -n "$AT" ] && reg ATENCAO "Há tarefas agendadas com at: $AT"

for f in /etc/periodic/*/* /usr/local/etc/periodic/*/*; do
  [ -f "$f" ] || continue
  orig="$MODELO/${f#/etc/}"
  inv "periodic|$f|$(hash_de "$f")"
  if [ -d "$MODELO/periodic" ]; then
    cmp -s "$orig" "$f" && continue
    reg ATENCAO "Script periódico extra ou alterado: $f ($(info_arq "$f"))"
  fi
  checar_texto "$f"
done
for f in /etc/periodic.conf /etc/periodic.conf.local /etc/daily.local /etc/weekly.local /etc/monthly.local; do
  [ -f "$f" ] || continue
  reg ATENCAO "Arquivo de rotina periódica fora do padrão: $f"
  checar_texto "$f"
done

# ------------------------------------------------------------------
secao "5. /etc/profile e arquivos de inicialização do shell"
for f in profile bashrc zshrc zprofile zshenv zlogin zlogout bashrc_Apple_Terminal \
         zshrc_Apple_Terminal csh.cshrc csh.login csh.logout paths; do
  comparar_original "/etc/$f"
done
for f in /etc/zshenv /etc/zlogin /etc/zlogout; do
  [ -f "$f" ] && reg ATENCAO "$f existe, mas não vem no macOS ($(info_arq "$f"))"
done
for f in /etc/paths.d/*; do
  [ -f "$f" ] || continue
  reg INFO "Caminho extra no PATH, de $f: $(tr '\n' ' ' < "$f")"
  inv "paths.d|$f|$(hash_de "$f")"
done

while IFS= read -r h; do
  [ -n "$h" ] || continue
  for f in "$h/.profile" "$h"/.bash* "$h"/.zsh* "$h/.zprofile" "$h/.zlogin" "$h/.zlogout" \
           "$h/.cshrc" "$h/.tcshrc" "$h/.config/fish/config.fish"; do
    [ -f "$f" ] || continue
    # Os históricos são examinados na seção 12.
    case "$f" in */.bash_history*|*/.zsh_history*) continue ;; esac
    inv "shell|$f|$(hash_de "$f")"
    P="$(stat -f '%Lp' "$f" 2>/dev/null)"
    case "$P" in
      *[2367]) reg ALERTA "$f pode ser alterado por qualquer usuário (permissão $P)" ;;
    esac
    checar_texto "$f" || reg OK "$f sem padrões suspeitos ($(info_arq "$f"))"
  done
done <<< "$CASAS"

# ------------------------------------------------------------------
secao "6. Itens de inicialização (LaunchAgents e LaunchDaemons)"

analisar_plist() {
  local f="$1" label prog args nome nivel motivo a i r
  if [ ! -r "$f" ]; then reg PULADO "Sem permissão para ler $f"; return; fi
  inv "launch|$f|$(hash_de "$f")"
  if ! plutil -lint -s "$f" >/dev/null 2>&1; then
    reg ATENCAO "Arquivo de inicialização inválido ou ilegível: $f"
    return
  fi
  label="$(plutil -extract Label raw -o - "$f" 2>/dev/null)" || label="sem rótulo"
  args="$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments' "$f" 2>/dev/null |
    sed '1d;$d' | sed 's/^[[:space:]]*//')"
  prog="$(plutil -extract Program raw -o - "$f" 2>/dev/null)" || prog=""
  [ -n "$prog" ] || prog="$(printf '%s\n' "$args" | head -n 1)"
  nome="${prog##*/}"
  nivel="INFO"
  motivo=""

  if /usr/libexec/PlistBuddy -c 'Print :EnvironmentVariables' "$f" 2>/dev/null | grep -q 'DYLD_INSERT_LIBRARIES'; then
    nivel="ALERTA"; motivo="$motivo injeta biblioteca com DYLD_INSERT_LIBRARIES;"
  fi

  if [ -z "$prog" ]; then
    motivo="$motivo sem programa declarado;"
    [ "$nivel" = "INFO" ] && nivel="ATENCAO"
  else
    case "$prog" in
      /*) ;;
      *) i="$(command -v -- "$prog" 2>/dev/null)"; [ -n "$i" ] && prog="$i" ;;
    esac
    if local_suspeito "$prog"; then
      nivel="ALERTA"; motivo="$motivo programa em local suspeito;"
    fi
    case "$prog" in
      */.*) motivo="$motivo caminho oculto;"; [ "$nivel" = "INFO" ] && nivel="ATENCAO" ;;
    esac
    if [ ! -e "$prog" ]; then
      motivo="$motivo programa não encontrado (sobra de desinstalação ou caminho sem acesso);"
      [ "$nivel" = "INFO" ] && nivel="ATENCAO"
    elif head -c 2 "$prog" 2>/dev/null | grep -q '#!'; then
      motivo="$motivo executa um script;"
      [ "$nivel" = "INFO" ] && nivel="ATENCAO"
      case "$label" in com.apple.*) nivel="ALERTA"; motivo="$motivo usa nome da Apple;" ;; esac
      checar_texto "$prog"
    else
      assinatura "$prog"
      motivo="$motivo $SIG_TXT;"
      case "$SIG_TIPO" in
        nenhuma|adhoc) [ "$nivel" = "INFO" ] && nivel="ATENCAO" ;;
        invalida) nivel="ALERTA" ;;
      esac
      case "$label" in
        com.apple.*)
          if [ "$SIG_TIPO" != "apple" ] || printf '%s\n' "$nome" | grep -Eq "$INTERPRETES"; then
            nivel="ALERTA"; motivo="$motivo usa nome da Apple sem ser programa próprio dela;"
          fi ;;
      esac
    fi
    if printf '%s\n' "$nome" | grep -Eq "$INTERPRETES"; then
      motivo="$motivo usa interpretador $nome;"
      [ "$nivel" = "INFO" ] && nivel="ATENCAO"
      while IFS= read -r a; do
        case "$a" in
          "$prog") ;;
          /*)
            if local_suspeito "$a"; then nivel="ALERTA"; motivo="$motivo script em local suspeito;"; fi
            [ -f "$a" ] && checar_texto "$a" ;;
        esac
      done <<< "$args"
    fi
  fi

  classifica "$(printf '%s' "$args" | tr '\n' ' ')"
  r=$?
  if [ $r -eq 2 ]; then
    nivel="ALERTA"; motivo="$motivo argumentos com padrão malicioso;"
  elif [ $r -eq 1 ]; then
    [ "$nivel" = "INFO" ] && nivel="ATENCAO"
    motivo="$motivo argumentos a conferir;"
  fi

  reg "$nivel" "$label:$motivo"
  det "arquivo: $f ($(info_arq "$f"))"
  det "comando: $(printf '%s' "${args:-$prog}" | tr '\n' ' ')"
}

N_ITENS=0
varrer_launch() {
  local f
  if [ -d "$1" ] && ! ls "$1" >/dev/null 2>&1; then
    reg PULADO "Sem acesso a $1"
    return
  fi
  for f in "$1"/* "$1"/.[!.]*; do
    [ -f "$f" ] || continue
    case "$f" in
      */.DS_Store|*/.localized) continue ;;
      */.*) reg ATENCAO "Arquivo oculto em pasta de inicialização: $f" ;;
    esac
    N_ITENS=$((N_ITENS + 1))
    analisar_plist "$f"
  done
}
varrer_launch /Library/LaunchDaemons
varrer_launch /Library/LaunchAgents
while IFS= read -r h; do
  [ -n "$h" ] && varrer_launch "$h/Library/LaunchAgents"
done <<< "$CASAS"
reg INFO "$N_ITENS itens de inicialização de terceiros analisados"

if [ $RAIZ -eq 1 ]; then
  BTM="$(limite 40 sfltool dumpbtm 2>/dev/null | sed -n 's/^[[:space:]]*Executable Path:[[:space:]]*//p' | sort -u)"
  if [ -n "$BTM" ]; then
    reg INFO "Programas em segundo plano registrados pelo Ventura (Itens de Início):"
    while IFS= read -r l; do
      det "$l"
      local_suspeito "$l" && reg ALERTA "Item de segundo plano em local suspeito: $l"
    done <<< "$BTM"
  fi
fi

# ------------------------------------------------------------------
secao "7. Outros mecanismos de persistência"
for k in LoginHook LogoutHook; do
  V="$(defaults read /Library/Preferences/com.apple.loginwindow $k 2>/dev/null)"
  [ -n "$V" ] && reg ALERTA "$k configurado: $V"
  if [ $RAIZ -eq 1 ]; then
    V="$(defaults read /var/root/Library/Preferences/com.apple.loginwindow $k 2>/dev/null)"
    [ -n "$V" ] && reg ALERTA "$k configurado para root: $V"
  fi
done
V="$(launchctl getenv DYLD_INSERT_LIBRARIES 2>/dev/null)"
[ -n "$V" ] && reg ALERTA "DYLD_INSERT_LIBRARIES definido no launchd: $V"
for f in /etc/launchd.conf /etc/rc.common /etc/rc.local /etc/rc.installer_cleanup /etc/rc.cleanup; do
  [ -f "$f" ] || continue
  [ -f "$MODELO/${f#/etc/}" ] && cmp -s "$f" "$MODELO/${f#/etc/}" && continue
  reg ATENCAO "Arquivo de inicialização antigo presente: $f ($(info_arq "$f"))"
  checar_texto "$f"
done
for f in /Library/StartupItems/* /etc/emond.d/rules/*; do
  [ -e "$f" ] || continue
  case "$f" in */SampleRules.plist) continue ;; esac
  reg ATENCAO "Mecanismo de inicialização incomum: $f ($(info_arq "$f"))"
  inv "persistencia|$f"
done
for d in /Library/Security/SecurityAgentPlugins /Library/ScriptingAdditions \
         /Library/DirectoryServices/PlugIns "/Library/Internet Plug-Ins" /Library/Spotlight \
         /Library/QuickLook "/Library/Input Methods" "/Library/Audio/Plug-Ins/HAL"; do
  for f in "$d"/*; do
    [ -e "$f" ] || continue
    case "$f" in */Disabled\ Plug-Ins|*/.localized) continue ;; esac
    inv "plugin|$f"
    assinatura "$f"
    case "$SIG_TIPO" in
      apple) ;;
      desenvolvedor) reg INFO "Extensão do sistema: $f, $SIG_TXT" ;;
      *) reg ATENCAO "Extensão do sistema: $f, $SIG_TXT" ;;
    esac
  done
done
for f in /etc/pam.d/*; do
  [ -f "$f" ] || continue
  if [ -f "$MODELO/pam.d/$(basename "$f")" ]; then
    cmp -s "$f" "$MODELO/pam.d/$(basename "$f")" || comparar_original "$f"
  elif [ -d "$MODELO/pam.d" ]; then
    reg ATENCAO "Regra de autenticação PAM extra: $f ($(info_arq "$f"))"
  fi
done

# ------------------------------------------------------------------
secao "8. Extensões de kernel, de sistema e perfis"
K="$(limite 60 kmutil showloaded --list-only 2>/dev/null | grep -v 'com\.apple\.' | grep -E '[a-zA-Z0-9]+\.[a-zA-Z0-9]+\.[a-zA-Z0-9]+')"
if [ -n "$K" ]; then
  while IFS= read -r l; do reg ATENCAO "Extensão de kernel de terceiros carregada: $l"; done <<< "$K"
else
  reg OK "Nenhuma extensão de kernel de terceiros carregada"
fi
X="$(limite 30 systemextensionsctl list 2>/dev/null | grep '\[activated')"
while IFS= read -r l; do
  [ -n "$l" ] || continue
  reg INFO "Extensão de sistema ativa: $l"
done <<< "$X"

if [ $RAIZ -eq 1 ]; then
  P="$(limite 40 profiles list -all 2>/dev/null | sed -n 's/.*profileIdentifier: *//p' | sort -u)"
  if [ -n "$P" ]; then
    while IFS= read -r l; do
      inv "perfil|$l"
      reg ATENCAO "Perfil de configuração instalado (adware usa isso para controlar o navegador): $l"
    done <<< "$P"
  else
    reg OK "Nenhum perfil de configuração encontrado"
  fi
fi
M="$(limite 20 profiles status -type enrollment 2>/dev/null | grep -i 'MDM enrollment: *Yes')"
[ -n "$M" ] && reg ATENCAO "Este Mac é gerenciado remotamente (MDM). Normal só se for de uma instituição."

# ------------------------------------------------------------------
secao "9. Processos em execução"
PROCS="$(ps -axo comm= 2>/dev/null | sort -u)"
N_PROC=0
while IFS= read -r p; do
  case "$p" in
    /*) ;;
    *) continue ;;
  esac
  case "$p" in
    /System/*|/bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*|/usr/libexec/*|/usr/lib/*) continue ;;
  esac
  N_PROC=$((N_PROC + 1))
  if [ ! -e "$p" ]; then
    reg ATENCAO "Processo cujo arquivo não existe mais ou não pode ser lido: $p"
    continue
  fi
  assinatura "$p"
  if local_suspeito "$p"; then
    reg ALERTA "Processo rodando de local suspeito: $p ($SIG_TXT)"
    continue
  fi
  case "$p" in
    /private/var/folders/*) reg ATENCAO "Processo rodando de pasta temporária: $p ($SIG_TXT)"; continue ;;
  esac
  case "$SIG_TIPO" in
    nenhuma|adhoc) reg ATENCAO "Processo sem autor identificado: $p ($SIG_TXT)" ;;
    invalida) reg ALERTA "Processo com $SIG_TXT: $p" ;;
  esac
done <<< "$PROCS"
reg INFO "$N_PROC programas de terceiros em execução verificados"

CMDS="$(ps -axww -o pid=,user=,command= 2>/dev/null | grep -Ei -e "$FORTE" | grep -v 'grep -E' | head -n 20)"
while IFS= read -r l; do
  [ -n "$l" ] && reg ALERTA "Processo com linha de comando de padrão malicioso: $l"
done <<< "$CMDS"

# ------------------------------------------------------------------
secao "10. Rede"
[ $RAIZ -eq 0 ] && reg PULADO "Sem sudo, só aparecem as conexões da sua própria conta"

# Campos: PID USUARIO ENDERECO
ESC="$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null </dev/null | awk 'NR > 1 {print $2, $3, $9}' | sort -u)"
while read -r pid u end; do
  [ -n "$pid" ] || continue
  p="$(ps -p "$pid" -o comm= 2>/dev/null </dev/null)"
  [ -n "$p" ] || continue
  assinatura "$p"
  porta="${end##*:}"
  msg="Porta $porta aberta em $end por $p, usuário $u ($SIG_TXT)"
  n="${p##*/}"
  case "$end" in
    127.*|"[::1]"*) escopo="local" ;;
    *) escopo="rede" ;;
  esac
  if printf '%s\n' "${n#-}" | grep -Eq '^(nc|ncat|netcat|socat|sh|bash|zsh|osascript)$'; then
    reg ALERTA "$msg"
  elif [ "$SIG_TIPO" = "invalida" ]; then
    reg ALERTA "$msg"
  elif [ "$SIG_TIPO" = "apple" ] || [ "$escopo" = "local" ]; then
    reg INFO "$msg"
  else
    reg ATENCAO "$msg"
  fi
done <<< "$ESC"

CON="$(lsof -nP -iTCP -sTCP:ESTABLISHED 2>/dev/null </dev/null |
  awk 'NR > 1 {split($9, a, "->"); if (a[2] !~ /^(127\.|\[::1\])/) print $2, a[2]}' | sort -u)"
N_CON=0
while read -r pid dest; do
  [ -n "$pid" ] || continue
  p="$(ps -p "$pid" -o comm= 2>/dev/null </dev/null)"
  [ -n "$p" ] || continue
  N_CON=$((N_CON + 1))
  n="${p##*/}"
  if printf '%s\n' "${n#-}" | grep -Eq '^(nc|ncat|netcat|socat|sh|bash|zsh|osascript)$'; then
    reg ALERTA "Shell ou ferramenta de rede conectada a $dest: $p (PID $pid)"
  elif printf '%s\n' "$n" | grep -Eiq '^(python[0-9.]*|perl[0-9.]*|ruby|php|curl)$'; then
    reg ATENCAO "Interpretador conectado a $dest: $p (PID $pid)"
  else
    printf '            %s -> %s\n' "$(limpar "$p")" "$dest" >> "$TMPD/conexoes"
  fi
done <<< "$CON"
reg INFO "$N_CON conexões externas ativas (lista completa só no relatório)"
[ -s "$TMPD/conexoes" ] && sort -u "$TMPD/conexoes" >> "$REL"

for s in "com.openssh.sshd|Login Remoto (SSH)" "com.apple.screensharing|Compartilhamento de Tela" \
         "com.apple.smbd|Compartilhamento de Arquivos" "com.apple.RemoteDesktop.agent|Gerenciamento Remoto"; do
  if launchctl print "system/${s%%|*}" >/dev/null 2>&1; then
    reg ATENCAO "${s#*|} está ativo. Desligue em Ajustes, Geral, Compartilhamento, se não usa."
  fi
done

H="$(grep -Ev '^[[:space:]]*(#|$)' /etc/hosts 2>/dev/null |
  grep -Ev '^[[:space:]]*(127\.0\.0\.1|::1|fe80::1%lo0)[[:space:]]+localhost[[:space:]]*$|^[[:space:]]*255\.255\.255\.255[[:space:]]+broadcasthost[[:space:]]*$')"
if [ -z "$H" ]; then
  reg OK "/etc/hosts sem redirecionamentos"
else
  while IFS= read -r l; do
    inv "hosts|$l"
    if printf '%s\n' "$l" | grep -Eiq 'apple\.com|icloud|google|microsoft|banco|bradesco|itau|caixa|santander|nubank|gov\.br|virus|malware|kaspersky|bitdefender'; then
      reg ALERTA "/etc/hosts altera um endereço sensível: $l"
    else
      reg ATENCAO "/etc/hosts tem entrada adicional: $l"
    fi
  done <<< "$(printf '%s\n' "$H" | head -n 50)"
fi
for f in /etc/resolver/*; do
  [ -f "$f" ] || continue
  reg ATENCAO "DNS alternativo por domínio: $f ($(tr '\n' ' ' < "$f"))"
done
D="$(scutil --dns 2>/dev/null | awk '/nameserver\[/ {print $3}' | sort -u | tr '\n' ' ')"
reg INFO "Servidores DNS em uso (confira se reconhece): ${D:-nenhum}"
PX="$(scutil --proxy 2>/dev/null)"
if printf '%s\n' "$PX" | grep -Eq '(HTTPEnable|HTTPSEnable|SOCKSEnable|ProxyAutoConfigEnable) : 1'; then
  reg ATENCAO "Há proxy configurado: $(printf '%s\n' "$PX" | grep -E 'Proxy|Port|URL' | tr -s ' \n' ' ')"
else
  reg OK "Nenhum proxy configurado"
fi

CERT="$(security dump-trust-settings -d 2>/dev/null </dev/null | sed -n 's/^Cert [0-9]*: //p')"
if [ -n "$CERT" ]; then
  while IFS= read -r l; do
    inv "certificado|$l"
    reg ATENCAO "Certificado raiz adicionado manualmente (permite interceptar HTTPS): $l"
  done <<< "$CERT"
else
  reg OK "Nenhum certificado raiz adicionado ao sistema"
fi

# ------------------------------------------------------------------
secao "11. SSH"
comparar_original /etc/ssh/sshd_config
comparar_original /etc/ssh/ssh_config
for f in /etc/ssh/sshd_config.d/* /etc/ssh/ssh_config.d/*; do
  [ -f "$f" ] && comparar_original "$f"
done
# Scripts executados a cada login por SSH. O macOS não cria nenhum deles.
checar_sshrc() {
  local l
  [ -f "$1" ] || return
  inv "sshrc|$1|$(hash_de "$1")"
  reg ATENCAO "Script executado a cada login por SSH, não vem no macOS: $1 ($(info_arq "$1"))"
  if checar_texto "$1"; then :; else det "nenhum padrão suspeito no conteúdo"; fi
  [ -r "$1" ] || return
  while IFS= read -r l; do
    [ -n "$l" ] && det "$l"
  done <<< "$(grep -aEv '^[[:space:]]*(#|$)' "$1" | head -n 20)"
}
checar_sshrc /etc/ssh/sshrc
while IFS= read -r h; do
  [ -n "$h" ] || continue
  checar_sshrc "$h/.ssh/rc"
  for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
    [ -f "$f" ] || continue
    if [ ! -r "$f" ]; then reg PULADO "Sem permissão para ler $f"; continue; fi
    while IFS= read -r l; do
      printf '%s\n' "$l" | grep -Eq '^[[:space:]]*(#|$)' && continue
      id_k="$(printf '%s\n' "$l" | awk '{print $NF}')"
      inv "chave_ssh|$f|$(printf '%s' "$l" | shasum -a 256 | cut -c1-16)|$id_k"
      reg ATENCAO "Chave autorizada a entrar por SSH em $f: $id_k"
      case "$l" in *command=*) reg ALERTA "Chave SSH com comando forçado em $f" ;; esac
    done < "$f"
  done
  if [ -r "$h/.ssh/config" ]; then
    S="$(grep -Ein '^[[:space:]]*(ProxyCommand|LocalCommand|PermitLocalCommand|RemoteForward)' "$h/.ssh/config")"
    while IFS= read -r l; do
      [ -n "$l" ] && reg ATENCAO "Opção a conferir em $h/.ssh/config, linha $l"
    done <<< "$S"
  fi
done <<< "$CASAS"

# ------------------------------------------------------------------
secao "12. Arquivos suspeitos"
A="$(find /private/tmp /private/var/tmp /Users/Shared -maxdepth 4 -type f -perm -100 \
  ! -path "$TMPD/*" 2>/dev/null | head -n 40)"
if [ -n "$A" ]; then
  while IFS= read -r f; do
    reg ATENCAO "Executável em pasta temporária ou compartilhada: $f ($(info_arq "$f"))"
  done <<< "$A"
else
  reg OK "Nenhum executável em pastas temporárias ou compartilhadas"
fi

A="$(find /usr/local /opt /Library /Applications /Users/Shared /private/var/tmp /private/tmp \
  -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | head -n 60)"
while IFS= read -r f; do
  [ -n "$f" ] || continue
  inv "suid|$f|$(hash_de "$f")"
  assinatura "$f"
  case "$SIG_TIPO" in
    apple) reg INFO "Arquivo com privilégio elevado (SUID/SGID): $f ($SIG_TXT)" ;;
    *) reg ATENCAO "Arquivo com privilégio elevado (SUID/SGID): $f ($SIG_TXT)" ;;
  esac
done <<< "$A"

# Vestígios de famílias conhecidas. A lista é curta de propósito e não
# substitui um antivírus.
ioc() { [ -e "$2" ] && { ACHOU_IOC=1; reg ALERTA "Vestígio associado a $1: $2"; }; }
ACHOU_IOC=0
ioc "Silver Sparrow" /tmp/agent.sh
ioc "ThiefQuest" /Library/AppQuest/com.apple.questd
ioc "ThiefQuest" /Library/LaunchDaemons/com.apple.questd.plist
ioc "Atomic Stealer" /Library/LaunchDaemons/com.finder.helper.plist
while IFS= read -r h; do
  [ -n "$h" ] || continue
  ioc "Silver Sparrow" "$h/Library/._insu"
  ioc "Silver Sparrow" "$h/Library/Application Support/agent_updater"
  ioc "Silver Sparrow" "$h/Library/Application Support/verx_updater"
  ioc "ThiefQuest" "$h/Library/AppQuest"
  ioc "KeRanger" "$h/Library/.kernel_pid"
  ioc "KeRanger" "$h/Library/.kernel_time"
  ioc "CookieMiner" "$h/Library/LaunchAgents/com.apple.rig2.plist"
  ioc "CookieMiner" "$h/Library/LaunchAgents/com.proxy.initialize.plist"
  ioc "Atomic Stealer" "$h/.helper"
  ioc "InvisibleFerret" "$h/.n2"
  ioc "SmoothOperator (3CX)" "$h/Library/Application Support/3CX Desktop App/.main_storage"
done <<< "$CASAS"
[ $ACHOU_IOC -eq 0 ] && reg OK "Nenhum vestígio da lista curta de malwares conhecidos"

while IFS= read -r h; do
  [ -n "$h" ] || continue
  for f in "$h/.zsh_history" "$h/.bash_history"; do
    [ -r "$f" ] || continue
    S="$(grep -aEi -e "$FORTE" "$f" 2>/dev/null |
      grep -Ev 'https://raw\.githubusercontent\.com/Homebrew/install/' | sort -u | head -n 15)"
    while IFS= read -r l; do
      [ -n "$l" ] && reg ATENCAO "Comando de risco já digitado ou colado no Terminal ($f): $l"
    done <<< "$S"
  done
done <<< "$CASAS"

# ------------------------------------------------------------------
secao "13. Permissões de privacidade (TCC)"
consultar_tcc() {
  local r
  [ -f "$1" ] || return
  r="$(sqlite3 -readonly "$1" "SELECT DISTINCT service || ' para ' || client FROM access WHERE auth_value = 2 AND service IN ('kTCCServiceAccessibility','kTCCServiceSystemPolicyAllFiles','kTCCServiceScreenCapture','kTCCServiceListenEvent','kTCCServicePostEvent','kTCCServiceMicrophone','kTCCServiceCamera') ORDER BY 1;" 2>/dev/null </dev/null)" || {
    reg PULADO "Não foi possível ler $1"
    return
  }
  while IFS= read -r l; do
    [ -n "$l" ] || continue
    inv "tcc|$l"
    l="$(printf '%s\n' "$l" | sed 's/^kTCCServiceAccessibility/Controle do computador/; s/^kTCCServiceSystemPolicyAllFiles/Acesso total ao disco/; s/^kTCCServiceScreenCapture/Gravação da tela/; s/^kTCCServiceListenEvent/Leitura do teclado/; s/^kTCCServicePostEvent/Simulação de teclado e mouse/; s/^kTCCServiceMicrophone/Microfone/; s/^kTCCServiceCamera/Câmera/')"
    case "$l" in
      *"para /tmp/"*|*"para /private/"*|*"para /Users/Shared/"*|*/.*) reg ALERTA "$l" ;;
      *) reg INFO "$l" ;;
    esac
  done <<< "$r"
}
if [ $ACESSO_TOTAL -eq 1 ]; then
  consultar_tcc "/Library/Application Support/com.apple.TCC/TCC.db"
  while IFS= read -r h; do
    [ -n "$h" ] && consultar_tcc "$h/Library/Application Support/com.apple.TCC/TCC.db"
  done <<< "$CASAS"
else
  reg PULADO "Requer sudo e Acesso Total ao Disco para o Terminal"
fi

# ------------------------------------------------------------------
secao "14. Navegadores"
while IFS= read -r h; do
  [ -n "$h" ] || continue
  for b in "Google/Chrome" "Microsoft Edge" "BraveSoftware/Brave-Browser" "Chromium" "Vivaldi"; do
    for d in "$h/Library/Application Support/$b"/*/Extensions/*; do
      [ -d "$d" ] || continue
      id_e="$(basename "$d")"
      [ ${#id_e} -eq 32 ] || continue
      nome="nome não informado"
      for m in "$d"/*/manifest.json; do
        [ -f "$m" ] && { nome="$(plutil -extract name raw -o - "$m" 2>/dev/null)" || nome="nome não informado"; }
      done
      inv "extensao|$b|$id_e"
      reg INFO "Extensão em $b: $nome ($id_e)"
    done
  done
done <<< "$CASAS"
for f in "/Library/Managed Preferences"/*.plist "/Library/Managed Preferences"/*/*.plist; do
  [ -f "$f" ] || continue
  case "$f" in
    *Chrome*|*Edge*|*Brave*|*Safari*|*firefox*) reg ATENCAO "Navegador controlado por política: $f" ;;
  esac
done
for a in com.google.Chrome com.microsoft.Edge com.brave.Browser; do
  V="$(defaults read "/Library/Preferences/$a" ExtensionInstallForcelist 2>/dev/null)"
  [ -n "$V" ] && reg ALERTA "Extensões forçadas em $a: $V"
done

# ------------------------------------------------------------------
secao "15. Aplicativos instalados"
if [ $RAPIDO -eq 1 ]; then
  reg PULADO "Assinatura dos aplicativos não verificada (modo rápido)"
else
  linha "Verificando assinaturas, pode levar alguns minutos..."
  N_APP=0
  LISTA="$TMPD/apps"
  find /Applications -maxdepth 2 -name '*.app' -prune -print > "$LISTA" 2>/dev/null
  while IFS= read -r h; do
    [ -n "$h" ] && [ -d "$h/Applications" ] && find "$h/Applications" -maxdepth 2 -name '*.app' -prune -print >> "$LISTA" 2>/dev/null
  done <<< "$CASAS"
  while IFS= read -r f; do
    N_APP=$((N_APP + 1))
    assinatura "$f"
    inv "app|$f"
    case "$SIG_TIPO" in
      nenhuma|adhoc) reg ATENCAO "Aplicativo sem autor identificado: $f ($SIG_TXT)" ;;
      invalida) reg ALERTA "Aplicativo com $SIG_TXT: $f" ;;
    esac
  done < "$LISTA"
  reg INFO "$N_APP aplicativos verificados"
fi

# ------------------------------------------------------------------
secao "16. Comparação com a base conhecida"
sort -u "$INVENTARIO" > "$TMPD/atual"
if [ -f "$BASE" ]; then
  # No modo rápido os aplicativos não são inventariados, então ficam de fora.
  if [ $RAPIDO -eq 1 ]; then grep -v '^app|' "$BASE" > "$TMPD/base"; else cat "$BASE" > "$TMPD/base"; fi
  comm -13 "$TMPD/base" "$TMPD/atual" > "$TMPD/novos"
  comm -23 "$TMPD/base" "$TMPD/atual" > "$TMPD/sumidos"
  if [ -s "$TMPD/novos" ]; then
    while IFS= read -r l; do reg ATENCAO "Novo ou alterado desde a base: $l"; done < "$TMPD/novos"
  else
    reg OK "Nada novo desde a base salva em $(stat -f '%Sm' "$BASE" 2>/dev/null)"
  fi
  while IFS= read -r l; do reg INFO "Não existe mais ou mudou: $l"; done < "$TMPD/sumidos"
else
  reg INFO "Ainda não há base. Depois de conferir este relatório, rode com --salvar-base."
fi
if [ $SALVAR_BASE -eq 1 ]; then
  if [ $RAPIDO -eq 1 ]; then
    reg PULADO "Base não salva: use --salvar-base sem --rapido, para incluir os aplicativos"
  elif [ -L "$PASTA_BASE" ] || [ -L "$BASE" ]; then
    reg ALERTA "Base não salva: $PASTA_BASE é um link simbólico inesperado"
  elif mkdir -p "$PASTA_BASE" && cp "$TMPD/atual" "$BASE"; then
    reg OK "Base salva em $BASE"
  else
    reg PULADO "Não consegui salvar a base em $BASE"
  fi
fi

# ------------------------------------------------------------------
secao "RESUMO"
linha "Alertas: $N_ALERTA   Atenção: $N_ATENCAO   Não verificados: $N_PULADO"
for n in ALERTA ATENCAO PULADO; do
  grep -q "^$n|" "$RESUMO" || continue
  linha ""
  case $n in
    ALERTA) linha "ALERTAS, investigue primeiro:" ;;
    ATENCAO) linha "ATENÇÃO, confirme se você reconhece:" ;;
    PULADO) linha "NÃO VERIFICADO:" ;;
  esac
  sed -n "s/^$n|/  * /p" "$RESUMO" > "$TMPD/parte"
  cat "$TMPD/parte"
  cat "$TMPD/parte" >> "$REL"
done
linha ""
linha "Um item listado não é prova de infecção, e uma lista vazia não garante que o Mac está limpo."
linha "Relatório salvo em: $REL"

[ $RAIZ -eq 1 ] && [ -n "$SUDO_USER" ] && chown -h "$SUDO_USER" "$REL" 2>/dev/null

[ $N_ALERTA -gt 0 ] && exit 2
[ $N_ATENCAO -gt 0 ] && exit 1
exit 0
