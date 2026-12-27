#!/bin/sh
# Met un poste Linux dans un domaine Active Directory (Windows Server ou Samba), installe l'agent linux-gpo, puis redémarre.
# Ensuite, on ouvre une session avec un compte du domaine, comme sous Windows.
#
#   curl -fsSL https://raw.githubusercontent.com/jonathan-pp/linux-gpo-agent/evolution-2026-12/rejoindre.sh | sudo sh
#
# Il demande le domaine, le nom du poste, le serveur DNS (facultatif) et un compte qui a le droit d'ajouter un poste au domaine.
# Le mot de passe n'est ni affiché, ni enregistré, ni visible dans la liste des programmes.
#
# Sans question (déploiement) :
#   curl … | sudo sh -s -- --domaine exemple.lan --dns 192.0.2.10      (questions déjà remplies, le reste est demandé)
#   sh rejoindre.sh --domaine exemple.lan --nom pc-01 --compte Administrator --mdp-fichier /chemin [--dns 192.0.2.10] [--ou "OU=Postes,DC=exemple,DC=lan"] --oui
# Autres options : --sans-agent, --sans-redemarrage ; --quitter retire le poste du domaine et remet les réglages d'avant.
#
# Debian, Ubuntu, Linux Mint, Fedora, RHEL, Rocky, Alma, openSUSE, Arch, Manjaro. (NixOS : voir packaging/nixos.)

DEPOT=jonathan-pp/linux-gpo-agent
REF=${REF:-evolution-2026-12}
ETAT=/var/lib/linux-gpo-domaine          # copies des fichiers modifiés, pour revenir en arrière

dire()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
info()  { printf '    %s\n' "$*"; }
rater() { printf '\n\033[1;31mErreur : %s\033[0m\n' "$*" >&2; exit 1; }

demander() {       # question, valeur proposée → REP
  [ "$TTY" = 1 ] || rater "réponse manquante ($1) : lancez le script dans un terminal, ou donnez toutes les options."
  printf '%s%s : ' "$1" "${2:+ [$2]}" > /dev/tty
  IFS= read -r REP < /dev/tty || exit 1
  REP=${REP:-$2}
}
demander_secret() {
  [ "$TTY" = 1 ] || rater "mot de passe manquant : utilisez --mdp-fichier."
  ancien=$(stty -g < /dev/tty); trap 'stty "$ancien" < /dev/tty; exit 1' INT TERM
  stty -echo < /dev/tty; printf '%s : ' "$1" > /dev/tty
  IFS= read -r REP < /dev/tty; stty "$ancien" < /dev/tty; trap - INT TERM
  printf '\n' > /dev/tty
}

garder() {         # copie d'origine d'un fichier, une seule fois
  mkdir -p "$ETAT/avant"; chmod 700 "$ETAT"
  n="$ETAT/avant/$(printf %s "$1" | tr / %)"
  [ -e "$n" ] || [ -e "$n.absent" ] && return 0
  if [ -e "$1" ]; then cp -pL "$1" "$n"; else : > "$n.absent"; fi
}
remettre() {       # tous les fichiers gardés reviennent
  for n in "$ETAT"/avant/*; do
    [ -e "$n" ] || continue
    f=$(basename "$n" | tr % /)
    case "$f" in
      *.absent) rm -f "${f%.absent}" ;;
      *) cp -p "$n" "$f" ;;
    esac
  done
  if [ -f "$ETAT/nm" ]; then
    { read -r CNX; read -r A; read -r B; read -r C; } < "$ETAT/nm"
    nmcli connection modify "$CNX" ipv4.dns "$A" ipv4.dns-search "$B" ipv4.ignore-auto-dns "${C:-no}" 2>/dev/null && nmcli -w 20 device reapply "$CARTE" >/dev/null 2>&1
  fi
  [ -f "$ETAT/nom" ] && nommer "$(cat "$ETAT/nom")"
  systemctl try-restart systemd-resolved 2>/dev/null
  rm -rf "$ETAT"
}

famille() {
  . /etc/os-release
  FAMILLE=autre
  for i in $ID ${ID_LIKE:-}; do
    case "$i" in
      nixos) rater "NixOS se règle dans sa configuration : voir packaging/nixos dans le dépôt $DEPOT." ;;
      debian|ubuntu) FAMILLE=debian ;;
      arch|archlinux) FAMILLE=arch ;;
      fedora|rhel|centos) FAMILLE=fedora ;;
      suse|opensuse*) FAMILLE=suse ;;
    esac
    [ "$FAMILLE" = autre ] || return 0
  done
  rater "distribution non prise en charge : ${PRETTY_NAME:-$ID}."
}

paquets() {
  dire "Installation des composants (quelques minutes)"
  J=$(mktemp)
  case "$FAMILLE" in
    debian) export DEBIAN_FRONTEND=noninteractive
            { apt-get update -q; apt-get install -y -q python3 adcli sssd sssd-ad sssd-tools libnss-sss libpam-sss krb5-user bind9-dnsutils curl ca-certificates; } > "$J" 2>&1 ;;
    fedora) dnf install -y python3 adcli sssd sssd-ad sssd-tools krb5-workstation oddjob-mkhomedir authselect bind-utils curl hostname > "$J" 2>&1 ;;
    suse)   zypper -n install python3 adcli sssd sssd-ad sssd-tools krb5-client bind-utils curl hostname pam-config libopenssl3 > "$J" 2>&1 ;;
    # jamais « -Sy » seul : Arch ne supporte pas une mise à jour partielle
    arch)   pacman -Syu --noconfirm --needed python samba sssd krb5 bind curl inetutils > "$J" 2>&1 ;;
  esac || { tail -15 "$J" >&2; rm -f "$J"; rater "les composants ne s'installent pas (détail ci-dessus). Le poste a-t-il Internet ?"; }
  rm -f "$J"
}

# Contrôleurs du domaine : « nom adresse » par ligne. $1 : domaine, $2 : serveur DNS (vide : ceux du poste)
controleurs() {
  python3 -I - "$1" "$2" <<'PY'
import random, socket, struct, sys
domaine, serveur = sys.argv[1:]
if serveur:
    serveurs = [serveur]
else:
    serveurs = []
    for f in ('/run/systemd/resolve/resolv.conf', '/etc/resolv.conf'):
        try:
            serveurs += [l.split()[1] for l in open(f) if l.startswith('nameserver') and len(l.split()) > 1]
        except OSError:
            pass
def nom(d, i):
    m, fin = [], None
    for _ in range(128):
        n = d[i]
        if n == 0:
            return '.'.join(m), (fin or i + 1)
        if n & 0xC0:
            fin = fin or i + 2
            i = struct.unpack('>H', d[i:i + 2])[0] & 0x3FFF
        else:
            m.append(d[i + 1:i + 1 + n].decode('ascii', 'replace'))
            i += 1 + n
    return '', len(d)
def demander(s, q, genre):
    ident = random.randint(0, 65535)
    p = struct.pack('>HHHHHH', ident, 0x100, 1, 0, 0, 0) + b''.join(bytes([len(x)]) + x.encode() for x in q.split('.')) + struct.pack('>BHH', 0, genre, 1)
    try:
        with socket.socket(socket.AF_INET6 if ':' in s else socket.AF_INET, socket.SOCK_DGRAM) as k:
            k.settimeout(3)
            k.sendto(p, (s, 53))
            r = k.recv(4096)
        nq, na, ns, ar = struct.unpack('>HHHH', r[4:12])
        i, res = 12, []
        for _ in range(nq):
            i = nom(r, i)[1] + 4
        for _ in range(na + ns + ar):
            n, i = nom(r, i)
            t, _, _, l = struct.unpack('>HHIH', r[i:i + 10])
            i += 10
            if t == genre == 33:
                res.append(nom(r, i + 6)[0])
            elif t == genre == 1 and n.lower() == q.lower():
                res.append(socket.inet_ntoa(r[i:i + 4]))
            i += l
        return res
    except (OSError, IndexError, struct.error):
        return []
for s in dict.fromkeys(serveurs):
    l = demander(s, '_ldap._tcp.dc._msdcs.' + domaine, 33)
    if l:
        for c in l:
            print(c.lower(), (demander(s, c, 1) or ['?'])[0])
        break
PY
}

regler_dns() {     # le poste demande ses noms au serveur DNS du domaine, même après un redémarrage
  IP=$1
  dire "Serveur DNS : $IP"
  CARTE=$(ip route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
  CNX=""
  command -v nmcli >/dev/null && CNX=$(nmcli -g GENERAL.CONNECTION device show "$CARTE" 2>/dev/null)
  if [ -n "$CNX" ] && [ "$CNX" != "--" ]; then
    mkdir -p "$ETAT"
    { echo "$CNX"; for c in dns dns-search ignore-auto-dns; do nmcli -g "ipv4.$c" connection show "$CNX"; done; } > "$ETAT/nm"
    nmcli connection modify "$CNX" ipv4.dns "$IP" ipv4.dns-search "$DOMAINE" ipv4.ignore-auto-dns yes || rater "NetworkManager refuse ce réglage DNS."
    nmcli -w 20 device reapply "$CARTE" >/dev/null 2>&1 || nmcli -w 30 connection up "$CNX" >/dev/null || rater "la connexion réseau ne redémarre pas."
    return 0
  fi
  if systemctl is-active -q systemd-resolved; then
    # seules les questions sur le domaine partent vers son serveur ; le reste garde le DNS actuel
    garder /etc/systemd/resolved.conf.d/domaine.conf
    mkdir -p /etc/systemd/resolved.conf.d
    printf '# rejoindre.sh (linux-gpo) : DNS du domaine\n[Resolve]\nDNS=%s\nDomains=%s\n' "$IP" "$DOMAINE" > /etc/systemd/resolved.conf.d/domaine.conf
    systemctl restart systemd-resolved
  fi
  # sans systemd-resolved, ou s'il tourne sans que le poste passe par lui
  if ! systemctl is-active -q systemd-resolved || ! grep -Eq '^nameserver +127\.0\.0\.5[34]' /etc/resolv.conf; then
    garder /etc/resolv.conf
    if grep -q dhcpcd /etc/resolv.conf; then
      garder /etc/resolv.conf.head; printf 'nameserver %s\n' "$IP" >> /etc/resolv.conf.head
    elif [ -f /etc/dhcp/dhclient.conf ]; then
      garder /etc/dhcp/dhclient.conf; printf '\nsupersede domain-name-servers %s;\nsupersede domain-search "%s";\n' "$IP" "$DOMAINE" >> /etc/dhcp/dhclient.conf
    fi
    [ -L /etc/resolv.conf ] && rm -f /etc/resolv.conf
    printf 'search %s\nnameserver %s\n' "$DOMAINE" "$IP" > /etc/resolv.conf
  fi
  sleep 1
}

nommer() {         # nom court du poste
  if command -v hostnamectl >/dev/null && hostnamectl set-hostname "$1" 2>/dev/null; then :; else hostname "$1"; echo "$1" > /etc/hostname; fi
}

decalage_horloge() {      # Kerberos refuse plus de 5 minutes d'écart : l'heure du contrôleur est prise s'il le faut
  D=$(python3 -I - "$1" <<'PY'
import socket, struct, sys, time
try:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(4)
        s.sendto(b'\x1b' + 47 * b'\0', (sys.argv[1], 123))
        t = struct.unpack('>I', s.recv(48)[40:44])[0] - 2208988800
    if t > 1.7e9:
        print(int(t - time.time()), t)
except OSError:
    pass
PY
)
  [ -n "$D" ] || return 0
  e=${D%% *}; e=${e#-}
  [ "$e" -gt 120 ] || return 0
  dire "L'horloge du poste a $((e / 60)) minutes d'écart avec le domaine : je la règle"
  date -s "@${D##* }" >/dev/null 2>&1 || info "Réglage refusé (conteneur ?) : la jonction peut échouer."
}

regler_kerberos() {
  garder /etc/krb5.conf
  ROYAUME=$(printf %s "$DOMAINE" | tr '[:lower:]' '[:upper:]')
  INCLURE=$(grep -h '^includedir' "$ETAT/avant/%etc%krb5.conf" 2>/dev/null)
  cat > /etc/krb5.conf <<E
# Écrit par rejoindre.sh (linux-gpo). Fichier d'origine : $ETAT/avant
$INCLURE
[libdefaults]
	default_realm = $ROYAUME
	dns_lookup_realm = false
	dns_lookup_kdc = true
	rdns = false
	forwardable = true
	default_ccache_name = FILE:/tmp/krb5cc_%{uid}

[domain_realm]
	.$DOMAINE = $ROYAUME
	$DOMAINE = $ROYAUME
E
  chmod 644 /etc/krb5.conf
}

regler_sessions() {
  dire "Ouverture de session avec les comptes du domaine"
  garder /etc/sssd/sssd.conf
  mkdir -p /etc/sssd
  ( umask 077; cat > /etc/sssd/sssd.conf <<E
# Écrit par rejoindre.sh (linux-gpo)
[sssd]
domains = $DOMAINE
services = nss, pam

[domain/$DOMAINE]
id_provider = ad
access_provider = ad
ad_domain = $DOMAINE
ad_hostname = $NOM.$DOMAINE
krb5_realm = $ROYAUME
# « jean » suffit pour ouvrir une session ; « jean@$DOMAINE » marche aussi (utile si un compte local a le même nom)
use_fully_qualified_names = False
# mot de passe retenu (chiffré) : la session s'ouvre aussi loin du réseau, comme sous Windows
cache_credentials = True
krb5_store_password_if_offline = True
ldap_id_mapping = True
default_shell = /bin/bash
fallback_homedir = /home/%u@%d
# le poste s'inscrit lui-même dans le DNS du domaine
dyndns_update = True
E
  )
  if systemctl cat sssd 2>/dev/null | grep -q '^User=sssd' && getent group sssd >/dev/null; then
    chown root:sssd /etc/sssd /etc/sssd/sssd.conf; chmod 640 /etc/sssd/sssd.conf
  else
    chmod 600 /etc/sssd/sssd.conf
  fi
  case "$FAMILLE" in
    debian) DEBIAN_FRONTEND=noninteractive pam-auth-update --package --enable sss mkhomedir ;;
    fedora) authselect select sssd with-mkhomedir --force --backup=avant-domaine >/dev/null && systemctl enable --now oddjobd >/dev/null 2>&1 ;;
    suse)   pam-config --add --sss --mkhomedir
            garder /etc/nsswitch.conf
            [ -f /etc/nsswitch.conf ] || cp /usr/etc/nsswitch.conf /etc/nsswitch.conf ;;
    arch)   pam_arch ;;
  esac || rater "l'ouverture de session (PAM) n'a pas pu être réglée."
  garder /etc/nsswitch.conf
  for b in passwd group shadow; do       # Debian et Fedora l'ont déjà fait
    grep -q "^$b:.*sss" /etc/nsswitch.conf || sed -i "s/^\($b:.*\)$/\1 sss/" /etc/nsswitch.conf
  done
  # LightDM (Mint, Xubuntu…) ne montre que les comptes locaux : il faut pouvoir taper un nom
  if [ -d /etc/lightdm ]; then
    garder /etc/lightdm/lightdm.conf.d/50-domaine.conf
    mkdir -p /etc/lightdm/lightdm.conf.d
    printf '[Seat:*]\ngreeter-show-manual-login=true\n' > /etc/lightdm/lightdm.conf.d/50-domaine.conf
  fi
  systemctl enable sssd >/dev/null 2>&1
  systemctl restart sssd || rater "le service sssd ne démarre pas (journalctl -u sssd)."
}

pam_arch() {       # Arch n'a pas d'outil pour cela ; les comptes locaux restent essayés en premier
  for f in system-auth su su-l; do garder /etc/pam.d/$f; done
  grep -q pam_sss.so /etc/pam.d/system-auth && return 0
  python3 -I - <<'PY'
import re
f = '/etc/pam.d/system-auth'
res = []
for x in open(f).read().splitlines():
    c = x.split()
    t = c[0].lstrip('-') if len(c) >= 3 else ''
    if t == 'auth' and 'pam_systemd_home.so' in x:       # il saute les lignes suivantes : il y en a une de plus
        x = x.replace('success=2', 'success=3')
    if t and 'pam_unix.so' in x:
        if t == 'auth':
            res += [re.sub(r'\[success=\d+ default=\w+\]', '[success=2 default=ignore]', x), 'auth       [success=1 default=bad]     pam_sss.so           use_first_pass']
            continue
        if t == 'account':
            res += [x, 'account    [default=bad success=ok user_unknown=ignore authinfo_unavail=ignore] pam_sss.so']
            continue
        if t == 'password':
            res += ['password   sufficient                  pam_sss.so', x]
            continue
        if t == 'session':
            res += [x, 'session    optional                    pam_mkhomedir.so     umask=0077', 'session    optional                    pam_sss.so']
            continue
    res.append(x)
if not any('success=2 default=ignore]' in x and 'pam_unix.so' in x for x in res):
    raise SystemExit('/etc/pam.d/system-auth a été personnalisé : à compléter à la main (pam_sss.so)')
open(f, 'w').write('\n'.join(res) + '\n')
for f in ('/etc/pam.d/su', '/etc/pam.d/su-l'):           # « su » n'y suit pas les réglages communs
    try:
        t = open(f).read()
    except OSError:
        continue
    open(f, 'w').write(re.sub(r'^(auth|account|session)\s+required\s+pam_unix\.so\s*$', r'\1            include         system-auth', t, flags=re.M))
PY
}

entrer() {         # compte du poste dans l'annuaire, et sa clé dans /etc/krb5.keytab
  if command -v adcli >/dev/null; then
    printf %s "$MDP" | adcli join --domain="$DOMAINE" --domain-controller="$DC" --login-user="$COMPTE" --stdin-password --computer-name="$NOM_COURT" --host-fqdn="$NOM.$DOMAINE" \
      --os-name="${NAME:-Linux}" --os-version="${VERSION_ID:-continue}" ${OU:+--domain-ou="$OU"}
    return
  fi
  # Arch : adcli n'est pas dans les dépôts, l'outil de Samba fait la même chose
  T=$(mktemp -d); chmod 700 "$T"
  printf '[global]\nsecurity = ads\nrealm = %s\nworkgroup = %s\nnetbios name = %s\nkerberos method = secrets and keytab\ndedicated keytab file = /etc/krb5.keytab\nprivate dir = %s\nstate directory = %s\ncache directory = %s\nlock directory = %s\n' \
    "$ROYAUME" "$(domaine_court)" "$NOM_COURT" "$T" "$T" "$T" "$T" > "$T/smb.conf"
  printf 'username = %s\npassword = %s\n' "$COMPTE" "$MDP" > "$T/qui"
  O=$(printf %s "$OU" | tr ',' '\n' | sed -n 's/^OU=//p' | tac | paste -sd/ -)
  net ads join -s "$T/smb.conf" -A "$T/qui" -S "$DC" --no-dns-updates "dnshostname=$NOM.$DOMAINE" ${O:+"createcomputer=$O"} "osName=${NAME:-Linux}" "osVer=${VERSION_ID:-continue}" \
    && { [ -s /etc/krb5.keytab ] || net ads keytab create -s "$T/smb.conf" -P; } && [ -s /etc/krb5.keytab ]
  r=$?; rm -rf "$T"; return $r
}

domaine_court() {  # nom NetBIOS, lu sans compte auprès du contrôleur
  net ads workgroup -S "$DC" --realm="$ROYAUME" 2>/dev/null | sed -n 's/^Workgroup: *//p' | grep . || printf %s "${ROYAUME%%.*}"
}

joindre() {
  dire "Entrée de $NOM dans $DOMAINE"
  essai=1
  while :; do
    J=$(mktemp)
    if entrer > "$J" 2>&1; then rm -f "$J"; return 0; fi
    m=$(cat "$J"); rm -f "$J"
    case "$m" in
      *"Preauthentication failed"*|*"not found in Kerberos database"*|*"Client not found"*|*"assword incorrect"*|*LOGON_FAILURE*|*"ogon failure"*) r="compte ou mot de passe incorrect."; refaire=1 ;;
      *"Clock skew"*) r="l'horloge du poste est trop décalée : réglez-la, puis relancez."; refaire=0 ;;
      *"xpired"*) r="le mot de passe de $COMPTE a expiré : changez-le d'abord."; refaire=0 ;;
      *"locked"*|*"LOCKED"*|*"revoked"*) r="le compte $COMPTE est verrouillé ou désactivé."; refaire=0 ;;
      *"nsufficient"*|*"ermission"*|*ACCESS_DENIED*|*"ccess denied"*|*"onstraint violation"*) r="$COMPTE n'a pas le droit d'ajouter ce poste (ou de reprendre un poste existant nommé $NOM_COURT)."; refaire=1 ;;
      *) r=$(printf %s "$m" | tail -1); refaire=0 ;;
    esac
    [ "$refaire" = 1 ] && [ -z "$MDPF" ] && [ $essai -lt 3 ] || { MDP=""; [ -n "${CHANGE:-}" ] && remettre; rater "$r Le poste n'est pas entré dans le domaine, ses réglages d'avant sont remis."; }
    printf '\033[1;31m    %s\033[0m\n' "$r"
    essai=$((essai + 1))
    demander "Compte autorisé à ajouter un poste" "$COMPTE"; COMPTE=${REP##*\\}
    demander_secret "Mot de passe"; MDP=$REP
  done
}

agent() {
  dire "Installation de l'agent linux-gpo (stratégies de groupe)"
  ici=$(cd "$(dirname "$0")" 2>/dev/null && pwd)
  if [ -f "$ici/install.sh" ] && [ -d "$ici/linux_gpo" ]; then sh "$ici/install.sh"; return; fi
  T=$(mktemp -d)
  curl -fsSL "https://github.com/$DEPOT/archive/refs/heads/$REF.tar.gz" | tar xz -C "$T" --strip-components=1 && sh "$T/install.sh"
  r=$?; rm -rf "$T"; return $r
}

quitter() {
  D=$(sed -n 's/^domains *= *//p' /etc/sssd/sssd.conf 2>/dev/null | cut -d, -f1)
  [ -n "$D" ] || rater "ce poste n'est pas dans un domaine."
  CARTE=$(ip route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
  if [ "$OUI" != 1 ]; then demander "Retirer ce poste de $D ? Les comptes du domaine ne pourront plus s'y connecter (oui/non)" non; [ "$REP" = oui ] || exit 0; fi
  if [ -z "$MDPF" ]; then
    demander "Compte autorisé à retirer le poste de l'annuaire (vide : le compte du poste y restera)" ""; COMPTE=${REP##*\\}
    [ -n "$COMPTE" ] && { demander_secret "Mot de passe"; MDP=$REP; }
  fi
  if [ -n "$COMPTE" ]; then
    { command -v adcli >/dev/null && printf %s "$MDP" | adcli delete-computer --domain="$D" --login-user="$COMPTE" --stdin-password; } || info "Compte du poste non supprimé de l'annuaire : à faire dans la console du domaine."
  fi
  [ -x /usr/bin/linux-gpo ] && /usr/bin/linux-gpo retirer-tout
  systemctl disable --now sssd >/dev/null 2>&1; rm -f /etc/krb5.keytab /etc/sssd/sssd.conf; rm -rf /var/lib/sss/db/* /var/lib/sss/mc/*
  sed -i 's/^domaine = .*/# domaine = /' /etc/linux-gpo/agent.conf 2>/dev/null
  [ "$FAMILLE" = debian ] && DEBIAN_FRONTEND=noninteractive pam-auth-update --package --remove sss mkhomedir 2>/dev/null
  [ "$FAMILLE" = fedora ] && authselect backup-restore avant-domaine 2>/dev/null
  [ "$FAMILLE" = suse ] && pam-config --delete --sss
  remettre
  dire "Ce poste n'est plus dans $D. Les dossiers personnels sont gardés dans /home."
  exit 0
}

principal() {
  DOMAINE=""; NOM=""; DNS=""; COMPTE=""; MDP=""; MDPF=""; OU=""; OUI=0; AGENT=1; REDEMARRER=1; QUITTER=0; DNSDEMANDE=1
  while [ $# -gt 0 ]; do
    case "$1" in
      --domaine) DOMAINE=$2; shift 2 ;;
      --nom) NOM=$2; shift 2 ;;
      --dns) DNS=$2; shift 2 ;;
      --compte) COMPTE=$2; shift 2 ;;
      --mdp-fichier) MDPF=$2; shift 2 ;;
      --ou) OU=$2; shift 2 ;;
      --oui) OUI=1; DNSDEMANDE=0; shift ;;
      --sans-agent) AGENT=0; shift ;;
      --sans-redemarrage) REDEMARRER=0; shift ;;
      --quitter) QUITTER=1; shift ;;
      -h|--help) echo "Voir l'en-tête du script : https://github.com/$DEPOT"; exit 0 ;;
      *) rater "option inconnue : $1" ;;
    esac
  done
  [ "$(id -u)" = 0 ] || rater "à lancer avec sudo."
  if (: < /dev/tty) 2>/dev/null; then TTY=1; else TTY=0; fi
  [ -z "$MDPF" ] || MDP=$(head -n1 "$MDPF") || rater "mot de passe illisible : $MDPF"
  famille
  [ "$QUITTER" = 0 ] || quitter
  [ ! -f /var/lib/samba/private/sam.ldb ] || rater "cette machine est un contrôleur de domaine : elle ne peut pas rejoindre un domaine."
  # une tentative restée en route (panne, coupure) se reprend en relançant le script
  if grep -qs '^ *id_provider *= *ad' /etc/sssd/sssd.conf && [ -f /etc/krb5.keytab ] && { [ -f "$ETAT/fait" ] || ! grep -q 'rejoindre.sh' /etc/sssd/sssd.conf; }; then
    rater "ce poste est déjà dans $(sed -n 's/^domains *= *//p' /etc/sssd/sssd.conf). Pour en changer : sh rejoindre.sh --quitter"
  fi

  printf '\n\033[1mRejoindre un domaine Active Directory\033[0m\n\n'
  while :; do
    [ -n "$DOMAINE" ] || { demander "Domaine (par exemple exemple.lan)" ""; DOMAINE=$REP; }
    DOMAINE=$(printf %s "$DOMAINE" | tr '[:upper:]' '[:lower:]' | sed 's/^ *//; s/[ .]*$//')
    if printf %s "$DOMAINE" | grep -Eq '^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$'; then break; fi
    [ "$OUI" = 0 ] || rater "nom de domaine invalide : $DOMAINE"
    info "Tapez le nom complet, avec un point."; DOMAINE=""
  done
  while :; do
    [ -n "$NOM" ] || { demander "Nom de ce poste" "$(cat /etc/hostname 2>/dev/null | cut -d. -f1)"; NOM=$REP; }
    NOM=$(printf %s "$NOM" | tr '[:upper:]' '[:lower:]')
    if printf %s "$NOM" | grep -Eq '^[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?$' && [ "$NOM" != localhost ] && ! printf %s "$NOM" | grep -Eq '^[0-9]+$'; then break; fi
    [ "$OUI" = 0 ] || rater "nom de poste invalide : $NOM"
    info "15 caractères au plus : lettres, chiffres et tirets."; NOM=""
  done
  NOM_COURT=$(printf %s "$NOM" | tr '[:lower:]' '[:upper:]')
  if [ -z "$DNS" ] && [ "$DNSDEMANDE" = 1 ]; then demander "Serveur DNS du domaine (Entrée : garder le DNS actuel)" ""; DNS=$REP; fi
  [ -n "$COMPTE" ] || { demander "Compte autorisé à ajouter un poste" Administrator; COMPTE=$REP; }
  COMPTE=${COMPTE##*\\}          # DOMAINE\compte
  [ -n "$MDPF" ] || { demander_secret "Mot de passe"; MDP=$REP; }

  paquets
  dire "Recherche du domaine $DOMAINE"
  while :; do
    l=$(controleurs "$DOMAINE" "$DNS")
    [ -z "$l" ] || break
    [ "$DNSDEMANDE" = 1 ] || rater "$DOMAINE introuvable${DNS:+ par $DNS} : donnez l'adresse de son serveur DNS avec --dns."
    info "$DOMAINE introuvable${DNS:+ par $DNS}. Il faut l'adresse d'un contrôleur du domaine."
    demander "Serveur DNS du domaine" ""; DNS=$REP
    [ -n "$DNS" ] || exit 1
  done
  DC=$(printf '%s\n' "$l" | head -1 | cut -d' ' -f1); DCIP=$(printf '%s\n' "$l" | head -1 | cut -d' ' -f2)
  info "Contrôleur trouvé : $DC ($DCIP)"

  CHANGE=1
  mkdir -p "$ETAT"; chmod 700 "$ETAT"
  [ -f "$ETAT/nom" ] || cat /etc/hostname > "$ETAT/nom" 2>/dev/null || hostname > "$ETAT/nom"
  [ -z "$DNS" ] || regler_dns "$DNS"
  case "$DOMAINE" in
    *.local) garder /etc/nsswitch.conf      # « .local » sert aussi à la découverte du réseau : le DNS du domaine doit répondre en premier
             [ -f /etc/nsswitch.conf ] && sed -i '/^hosts:/s/ mdns[46]*_minimal \[NOTFOUND=return\]//' /etc/nsswitch.conf ;;
  esac
  nommer "$NOM"
  [ -d /etc/cloud/cloud.cfg.d ] && { garder /etc/cloud/cloud.cfg.d/99-domaine.cfg; printf 'preserve_hostname: true\nmanage_etc_hosts: false\n' > /etc/cloud/cloud.cfg.d/99-domaine.cfg; }
  garder /etc/hosts
  grep -v '^127\.0\.1\.1[[:space:]]' /etc/hosts > "$ETAT/hosts"; printf '127.0.1.1\t%s.%s %s\n' "$NOM" "$DOMAINE" "$NOM" >> "$ETAT/hosts"
  cat "$ETAT/hosts" > /etc/hosts; rm -f "$ETAT/hosts"
  [ "$DCIP" = '?' ] || decalage_horloge "$DCIP"
  regler_kerberos
  joindre
  regler_sessions

  dire "Vérification"
  i=0
  while ! getent passwd "$COMPTE@$DOMAINE" >/dev/null; do
    i=$((i + 1)); [ $i -lt 20 ] || { info "Les comptes du domaine ne sont pas encore visibles : ils le seront après le redémarrage, sinon voyez journalctl -u sssd."; break; }
    sleep 1
  done
  [ $i -ge 20 ] || info "Le compte $COMPTE@$DOMAINE est reconnu par ce poste."
  MDP=""; : > "$ETAT/fait"
  [ "$AGENT" = 0 ] || agent || info "L'agent n'est pas installé. Le poste est bien dans le domaine ; pour réessayer : https://github.com/$DEPOT"

  printf '\n\033[1;32m%s est dans le domaine %s.\033[0m\n' "$NOM" "$DOMAINE"
  info "Après le redémarrage, ouvrez une session avec un compte du domaine : « jean » ou « jean@$DOMAINE »."
  [ "$REDEMARRER" = 1 ] || exit 0
  if [ "$OUI" != 1 ]; then demander "Redémarrer maintenant ? (oui/non)" oui; case "$REP" in o*|O*) ;; *) info "Redémarrez avant d'ouvrir une session."; exit 0 ;; esac; fi
  systemctl reboot
}

# tout est lu avant d'être exécuté : un téléchargement coupé ne laisse pas le poste à moitié réglé
principal "$@"
