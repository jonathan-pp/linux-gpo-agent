"""Tests de l’agent sans domaine : python3 -m unittest discover -s tests"""
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, os.path.dirname(__file__))

from linux_gpo import cli, preg, sid, systeme  # noqa: E402
from linux_gpo.conf import Conf  # noqa: E402
from linux_gpo.gpo import Compte, liste  # noqa: E402
from outils_gpo import REG_DWORD, REG_MULTI_SZ, REG_SZ, ecrire, inf, pol, vgp  # noqa: E402

K = r'Software\Policies\LinuxGPO'
KS = r'Software\Policies\Samba\Unix Settings'
DOM_SID = 'S-1-5-21-1-2-3'


def ace(typ, masque, s, objet=None):
    corps = struct.pack('<I', masque)
    if typ in (5, 6):
        corps += struct.pack('<I', 1 if objet else 0) + (objet.bytes_le if objet else b'')
    corps += sid.sid_binaire(s)
    return struct.pack('<BBH', typ, 0, 4 + len(corps)) + corps


def descripteur(aces):
    acl_corps = b''.join(aces)
    acl = struct.pack('<BBHHH', 4, 0, 8 + len(acl_corps), len(aces), 0) + acl_corps
    return struct.pack('<BBHIIII', 1, 0, 0x8004, 0, 0, 0, 20) + acl


def sd_standard(filtre=sid.UTILISATEURS_AUTHENTIFIES, refus=None):
    a = [ace(0, 0x20094, sid.UTILISATEURS_AUTHENTIFIES)]
    if refus:
        a.insert(0, ace(6, 0x100, refus, sid.APPLIQUER_GPO))
    a.append(ace(5, 0x100, filtre, sid.APPLIQUER_GPO))
    return descripteur(a)


class Formats(unittest.TestCase):
    def test_registry_pol(self):
        b = pol([(K + r'\Desktop', 'DisableCommandLine', REG_DWORD, 1), (KS + r'\Messages', 'motd', REG_SZ, 'Bonjour\nà tous')])
        e = preg.lire_pol(b)
        self.assertEqual(e[0], (K + r'\Desktop', 'DisableCommandLine', REG_DWORD, 1))
        self.assertEqual(e[1][3], 'Bonjour\nà tous')

    def test_inf(self):
        d = preg.lire_inf(inf({'Privilege Rights': {'SeInteractiveLogonRight': '*S-1-5-32-544'}}))
        self.assertEqual(d['privilege rights']['seinteractivelogonright'], '*S-1-5-32-544')

    def test_sid(self):
        s = 'S-1-5-21-111-222-333-512'
        self.assertEqual(sid.sid_texte(sid.sid_binaire(s)), s)

    def test_filtrage(self):
        jeton = {'S-1-5-21-1-2-3-1105', sid.UTILISATEURS_AUTHENTIFIES, sid.TOUT_LE_MONDE}
        self.assertTrue(sid.peut_appliquer(sd_standard(), jeton))
        # filtrée sur un groupe dont le compte n’est pas membre
        self.assertFalse(sid.peut_appliquer(sd_standard(filtre='S-1-5-21-1-2-3-9999'), jeton))
        # refus explicite
        self.assertFalse(sid.peut_appliquer(sd_standard(refus='S-1-5-21-1-2-3-1105'), jeton))


class FauxAnnuaire:
    def __init__(self, objets):
        self.objets = objets
        self.conf = Conf(domaine='exemple.local')
        self.serveur = 'dc'

    def controleur(self):
        return 'dc'

    def chercher(self, base, filtre='(objectClass=*)', attrs=None, portee='base', controles=None):
        if portee == 'base':
            return [dict(self.objets[base], dn=base)] if base in self.objets else []
        if base.startswith('CN=Policies'):
            return [dict(v, dn=k) for k, v in self.objets.items() if k.startswith('CN={') and v['cn'][0].decode() in filtre]
        return []


def g(guid, nom, filtre=sid.UTILISATEURS_AUTHENTIFIES, drapeaux=0):
    return {'cn': [guid.encode()], 'displayname': [nom.encode()], 'gpcfilesyspath': [f'\\\\exemple.local\\SysVol\\{guid}'.encode()],
            'versionnumber': [b'65537'], 'flags': [str(drapeaux).encode()], 'ntsecuritydescriptor': [sd_standard(filtre)]}


def lien(guid, opt=0):
    return f'[LDAP://cn={guid},cn=policies,cn=system,DC=exemple,DC=local;{opt}]'


class Ordre(unittest.TestCase):
    def test_ordre_windows(self):
        base = 'DC=exemple,DC=local'
        A, B, C, D, E, F = ['{%s}' % str(uuid.UUID(int=i)).upper() for i in range(1, 7)]
        objets = {
            base: {'gplink': [(lien(A) + lien(F, 2)).encode()]},
            'OU=Site,' + base: {'gplink': [(lien(B) + lien(C)).encode()], 'gpoptions': [b'0']},
            'OU=Postes,OU=Site,' + base: {'gplink': [(lien(D) + lien(E, 1)).encode()], 'gpoptions': [b'1']},
        }
        for guid, nom in ((A, 'A'), (B, 'B'), (C, 'C'), (D, 'D'), (E, 'E'), (F, 'F')):
            objets[f'CN={guid},CN=Policies,CN=System,{base}'] = g(guid, nom)
        compte = Compte('CN=PC1,OU=Postes,OU=Site,' + base, 'S-1-5-21-1-2-3-1105', True, {sid.UTILISATEURS_AUTHENTIFIES})
        a = FauxAnnuaire(objets)
        import linux_gpo.gpo as m
        m.site = lambda a: None
        noms = [x.nom for x in liste(a, compte)]
        # Postes bloque l’héritage : seule F (appliquée) vient du domaine ; E est désactivée ; F passe en dernier
        self.assertEqual(noms, ['D', 'F'])
        objets['OU=Postes,OU=Site,' + base]['gpoptions'] = [b'0']
        self.assertEqual([x.nom for x in liste(a, compte)], ['A', 'B', 'C', 'D', 'F'])
        # partie ordinateur désactivée
        objets[f'CN={B},CN=Policies,CN=System,{base}']['flags'] = [b'2']
        self.assertEqual([x.nom for x in liste(a, compte)], ['A', 'C', 'D', 'F'])

    def test_boucle_de_rappel(self):
        from linux_gpo.gpo import bouclage
        base = 'DC=exemple,DC=local'
        A, P, U = ['{%s}' % str(uuid.UUID(int=i)).upper() for i in range(1, 4)]
        objets = {base: {'gplink': [lien(A).encode()]},
                  'OU=Postes,' + base: {'gplink': [lien(P).encode()]},
                  'OU=Gens,' + base: {'gplink': [lien(U).encode()]}}
        for guid, nom in ((A, 'A'), (P, 'Profil'), (U, 'U')):
            objets[f'CN={guid},CN=Policies,CN=System,{base}'] = g(guid, nom)
        a = FauxAnnuaire(objets)
        u = Compte('CN=Jean Dupont,OU=Gens,' + base, 'S-1-5-21-1-2-3-1106', False, {sid.UTILISATEURS_AUTHENTIFIES})
        # sans boucle de rappel, la GPO de l’OU des postes ne touche pas l’utilisateur
        self.assertEqual([x.nom for x in liste(a, u)], ['A', 'U'])
        self.assertEqual([x.nom for x in bouclage(a, u, 'CN=PC1,OU=Postes,' + base, 1)], ['U', 'A', 'Profil'])
        self.assertEqual([x.nom for x in bouclage(a, u, 'CN=PC1,OU=Postes,' + base, 2)], ['A', 'Profil'])
        # partie utilisateur désactivée : ignorée aussi en boucle de rappel
        objets[f'CN={P},CN=Policies,CN=System,{base}']['flags'] = [b'1']
        self.assertEqual([x.nom for x in bouclage(a, u, 'CN=PC1,OU=Postes,' + base, 2)], ['A'])


class Application(unittest.TestCase):
    """Application complète dans une racine de test (aucune commande système n’est lancée)."""

    def setUp(self):
        self.racine = tempfile.mkdtemp()
        self.gpo = tempfile.mkdtemp()
        self.etat = tempfile.mkdtemp()
        systeme.RACINE = self.racine
        for p, t in (('/etc/os-release', 'ID=debian\n'), ('/etc/motd', 'motd d’origine\n'), ('/etc/sudoers', '@includedir /etc/sudoers.d\n'),
                     ('/etc/ssh/sshd_config', 'PermitRootLogin yes\n'), ('/etc/dconf/profile/gdm', 'user-db:user\nsystem-db:gdm\n'),
                     ('/etc/xdg/kdeglobals', '[General]\nfoo=1\n')):
            ecrire(self.racine, p.lstrip('/'), t)
        os.makedirs(os.path.join(self.racine, 'usr/share/plasma'))
        os.makedirs(os.path.join(self.racine, 'etc/polkit-1/rules.d'))

    def tearDown(self):
        systeme.RACINE = ''
        for d in (self.racine, self.gpo, self.etat):
            shutil.rmtree(d)

    def lire(self, p):
        with open(self.racine + p, encoding='utf-8') as fh:
            return fh.read()

    def passer(self):
        return cli.main(['hors-ligne', self.gpo, '--etat', self.etat])

    def test_cycle(self):
        g1 = os.path.join(self.gpo, '1-domaine')
        ecrire(g1, 'Machine/Registry.pol', pol([
            (KS + r'\Messages', 'motd', REG_SZ, 'Poste du domaine'),
            (KS + r'\Sudo Rights', '1', REG_SZ, 'root ALL=(ALL) NOPASSWD: /usr/bin/true'),
            (KS + r'\Daily Scripts', 'nettoyage', REG_SZ, 'rm -rf /tmp/zz-*'),
            (K + r'\Desktop', 'DisableCommandLine', REG_DWORD, 1),
            (K + r'\Desktop', 'LockDelay', REG_DWORD, 300),
            (K + r'\Permissions', 'DenySoftwareInstall', REG_DWORD, 1),
            (K + r'\Permissions', 'AdminGroups', REG_SZ, 'sudo'),
            (K + r'\SSH', 'PermitRootLogin', REG_SZ, 'no'),
            (r'Software\Policies\Mozilla\Firefox', 'DisableTelemetry', REG_DWORD, 1),
            (r'Software\Policies\Mozilla\Firefox\WebsiteFilter\Block', '1', REG_SZ, 'https://*.exemple.com/*'),
            (r'Software\Policies\Google\Chrome', 'SyncDisabled', REG_DWORD, 1),
            (r'Software\Policies\Google\Chrome', 'IncognitoModeAvailability', REG_DWORD, 1),
            (r'Software\Policies\Google\Chrome\URLBlocklist', '1', REG_SZ, 'exemple.com'),
            (r'Software\Policies\Microsoft\Windows\RemovableStorageDevices', 'Deny_All', REG_DWORD, 1),
        ]))
        ecrire(g1, 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf',
               inf({'Registry Values': {r'MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\DontDisplayLastUserName': '4,1',
                                        r'MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeText': '7,Usage réservé,au personnel'}}))
        ecrire(g1, 'MACHINE/VGP/VTLA/Unix/Files/manifest.xml', vgp(
            '<file_properties><source>conf.txt</source><target>/etc/zz-deploye.conf</target><user>root</user><group>root</group>'
            '<permissions type="user"><read/><write/></permissions><permissions type="other"><read/></permissions></file_properties>'))
        ecrire(g1, 'MACHINE/VGP/VTLA/Unix/Files/conf.txt', 'cle=valeur\n')
        # une seconde GPO, appliquée après, remplace le message
        g2 = os.path.join(self.gpo, '2-ou')
        ecrire(g2, 'MACHINE/Registry.pol', pol([(KS + r'\Messages', 'motd', REG_SZ, 'Poste du service compta')]))
        self.assertEqual(self.passer(), 0)

        self.assertEqual(self.lire('/etc/motd'), 'Poste du service compta\n')
        self.assertIn('Usage réservé\nau personnel', self.lire('/etc/issue'))
        self.assertIn('root ALL=(ALL) NOPASSWD: /usr/bin/true', self.lire('/etc/sudoers.d/50-linux-gpo'))
        self.assertEqual(os.stat(self.racine + '/etc/sudoers.d/50-linux-gpo').st_mode & 0o777, 0o440)
        self.assertEqual(self.lire('/etc/ssh/sshd_config.d/10-linux-gpo.conf').splitlines()[-1], 'PermitRootLogin no')
        self.assertTrue(self.lire('/etc/ssh/sshd_config').startswith('# >>> linux-gpo'))
        db = self.lire('/etc/dconf/db/linux-gpo.d/00-linux-gpo')
        self.assertIn('disable-command-line=true', db)
        self.assertIn('idle-delay=uint32 300', db)
        self.assertIn('/org/gnome/desktop/lockdown/disable-command-line', self.lire('/etc/dconf/db/linux-gpo.d/locks/00-linux-gpo'))
        self.assertIn('system-db:linux-gpo', self.lire('/etc/dconf/profile/user'))
        self.assertIn('disable-user-list=true', self.lire('/etc/dconf/db/gdm.d/90-linux-gpo'))
        self.assertIn('[KDE Action Restrictions][$i]\nshell_access=false', self.lire('/etc/xdg/kdeglobals'))
        self.assertIn('foo=1', self.lire('/etc/xdg/kdeglobals'))
        self.assertIn('Timeout=5', self.lire('/etc/xdg/kscreenlockerrc'))
        regles = self.lire('/etc/polkit-1/rules.d/40-linux-gpo.rules')
        self.assertIn('org.freedesktop.packagekit.', regles)
        self.assertIn('org.freedesktop.udisks2.', regles)
        self.assertIn('install usb_storage /bin/false', self.lire('/etc/modprobe.d/linux-gpo-stockage.conf'))
        ff = json.loads(self.lire('/etc/firefox/policies/policies.json'))['policies']
        self.assertEqual(ff, {'DisableTelemetry': True, 'WebsiteFilter': {'Block': ['https://*.exemple.com/*']}})
        gc = json.loads(self.lire('/etc/opt/chrome/policies/managed/linux-gpo.json'))
        self.assertEqual(gc, {'SyncDisabled': True, 'IncognitoModeAvailability': 1, 'URLBlocklist': ['exemple.com']})
        self.assertEqual(self.lire('/etc/zz-deploye.conf'), 'cle=valeur\n')
        self.assertEqual(os.stat(self.racine + '/etc/zz-deploye.conf').st_mode & 0o777, 0o604)
        scripts = os.listdir(self.racine + '/var/lib/linux-gpo/scripts')
        self.assertEqual(len(scripts), 1)
        self.assertTrue(any(u.endswith('.timer') for u in os.listdir(self.racine + '/run/systemd/system')))

        # deuxième passage identique : rien ne change
        avant = {os.path.join(dp, p): os.stat(os.path.join(dp, p)).st_mtime_ns for dp, _, fs in os.walk(self.racine) for p in fs}
        self.assertEqual(self.passer(), 0)
        apres = {os.path.join(dp, p): os.stat(os.path.join(dp, p)).st_mtime_ns for dp, _, fs in os.walk(self.racine) for p in fs}
        self.assertEqual({k for k in avant if avant[k] != apres.get(k)}, set())

        # GPO retirées : le poste revient à l’état d’origine
        shutil.rmtree(g1)
        shutil.rmtree(g2)
        self.assertEqual(self.passer(), 0)
        self.assertEqual(self.lire('/etc/motd'), 'motd d’origine\n')
        self.assertFalse(os.path.exists(self.racine + '/etc/issue'))
        self.assertEqual(self.lire('/etc/ssh/sshd_config'), 'PermitRootLogin yes\n')
        self.assertEqual(self.lire('/etc/xdg/kdeglobals'), '[General]\nfoo=1\n')
        for p in ('/etc/sudoers.d/50-linux-gpo', '/etc/dconf/db/linux-gpo.d/00-linux-gpo', '/etc/dconf/profile/user',
                  '/etc/polkit-1/rules.d/40-linux-gpo.rules', '/etc/firefox/policies/policies.json', '/etc/zz-deploye.conf',
                  '/etc/xdg/kscreenlockerrc'):
            self.assertFalse(os.path.exists(self.racine + p), p)

    def test_format_admx(self):
        """Valeurs telles que les écrit l’éditeur de Windows avec LinuxGPO.admx."""
        ecrire(self.gpo, '1/MACHINE/Registry.pol', pol([
            (K + r'\Software\Install', '**delvals.', REG_SZ, ' '), (K + r'\Software\Install', '1', REG_SZ, 'ancien'),
            (K + r'\Messages', 'motd', REG_MULTI_SZ, ['ligne 1', 'ligne 2'])]))
        ecrire(self.gpo, '2/MACHINE/Registry.pol', pol([
            (K + r'\Software\Install', '**delvals.', REG_SZ, ' '), (K + r'\Software\Install', '1', REG_SZ, 'tree'),
            (K + r'\Desktop', 'LoginBanner', REG_MULTI_SZ, ['Bienvenue', 'Usage réservé']), (K + r'\Desktop', '**del.LockDelay', REG_SZ, ' ')]))
        self.assertEqual(self.passer(), 0)
        self.assertEqual(self.lire('/etc/motd'), 'ligne 1\nligne 2\n')
        with open(os.path.join(self.etat, 'rapport.json'), encoding='utf-8') as fh:
            r = json.load(fh)['reglages']
        self.assertEqual([l for l in r['logiciels'] if 'tree' in l or 'ancien' in l], ['tree : à installer'])
        self.assertIn('banniere : Bienvenue\nUsage réservé', r['bureau'])


class Raccourcis(unittest.TestCase):
    def test_cibles(self):
        from linux_gpo.ext import raccourcis as r
        d = tempfile.mkdtemp()
        try:
            for n, nom in (('org.mozilla.firefox', 'Firefox'), ('google-chrome', 'Google Chrome'), ('vlc', 'VLC media player')):
                ecrire(d, n + '.desktop', f'[Desktop Entry]\nType=Application\nName={nom}\nExec={n}\n')
            l = {n[:-8]: os.path.join(d, n) for n in os.listdir(d)}
            self.assertTrue(r.trouver_application('Firefox', l).endswith('org.mozilla.firefox.desktop'))
            self.assertTrue(r.trouver_application(r'C:\Program Files\Google\Chrome\Application\chrome.exe', l).endswith('google-chrome.desktop'))
            self.assertTrue(r.trouver_application('VLC media player', l).endswith('vlc.desktop'))
            self.assertIsNone(r.trouver_application('notepad++', l))
            self.assertIn('URL=smb://dc01/Commun', r.lanceur(r'\\dc01\Commun', 'Commun', '', l))
            self.assertIn('Type=Link', r.lanceur('https://intranet.exemple.local', 'Intranet', '', l))
            self.assertIn('Exec=vlc', r.lanceur('vlc', 'VLC', '', l))
        finally:
            shutil.rmtree(d)


class Maj(unittest.TestCase):
    def test_sources_et_installation(self):
        import io
        import tarfile
        from unittest import mock
        from linux_gpo import maj

        c = Conf(domaine='exemple.local', serveur='dc01.exemple.local')
        self.assertEqual(maj.sources(c), ['https://dc01.exemple.local:8443/linux/linux-gpo.tar.gz', maj.GITHUB])
        self.assertEqual(maj.sources(Conf(domaine='x', options={'source_maj': 'github'})), [maj.GITHUB])

        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        trace = os.path.join(d, 'installe')
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as t:
            for nom, contenu in (('agent/linux_gpo/__init__.py', b''), ('agent/install.sh', f'echo ok >> {trace}\n'.encode())):
                i = tarfile.TarInfo(nom)
                i.size = len(contenu)
                t.addfile(i, io.BytesIO(contenu))
        c.etat = d
        with mock.patch.object(maj, 'telecharger', return_value=buf.getvalue()):
            maj.mettre_a_jour(c)
            maj.mettre_a_jour(c)  # même archive : rien à faire
        with open(trace) as fh:
            self.assertEqual(fh.read(), 'ok\n')
        with mock.patch.object(maj, 'telecharger', return_value=b'pas une archive'), \
                self.assertRaises(systeme.ErreurAgent):
            maj.mettre_a_jour(c, True)

    def test_certificat_de_la_console_toujours_verifie(self):
        import ssl
        from unittest import mock
        from linux_gpo import maj
        vus = []

        def ouvrir(req, timeout, context):
            vus.append(context)
            raise OSError('arrêt du test')
        with mock.patch.object(maj.urllib.request, 'urlopen', side_effect=ouvrir):
            for url in ('https://dc01.exemple.local:8443/linux/linux-gpo.tar.gz', maj.GITHUB):
                with self.assertRaises(OSError):
                    maj.telecharger(url)
        self.assertEqual([(c.verify_mode, c.check_hostname) for c in vus], [(ssl.CERT_REQUIRED, True)] * 2)


class Autorites(unittest.TestCase):
    """Autorités publiées dans l’annuaire → magasin du système, Firefox et base NSS de la session."""

    def setUp(self):
        from linux_gpo.fichiers import Fichiers
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.f = Fichiers(os.path.join(self.d, 'etat'))
        self.ca = b'\x30\x82' + bytes(range(200))

    def contexte(self, ders):
        from types import SimpleNamespace
        cfg = 'CN=Configuration,DC=exemple,DC=local'

        class Annuaire:
            def chercher(self, base, filtre, attrs=None, portee='base'):
                if base == '':
                    return [{'dn': '', 'configurationnamingcontext': [cfg.encode()]}]
                assert base.endswith(',CN=Services,' + cfg) and portee == 'one'
                return [{'dn': 'CN=EXEMPLE-CA,' + base, 'cacertificate': ders}]
        return SimpleNamespace(annuaire=Annuaire(), conf=SimpleNamespace(base='DC=exemple,DC=local'), f=self.f, simuler=False,
                               pol=SimpleNamespace(entrees=lambda cle: []), rapport={},
                               noter=lambda e, t: None)

    def test_magasin_firefox_et_retrait(self):
        from types import SimpleNamespace
        from unittest import mock
        from linux_gpo.ext import certificats, navigateurs
        commandes = []
        lancer = lambda cmd, **k: commandes.append(cmd) or SimpleNamespace(returncode=0, stdout='', stderr='')
        with mock.patch.object(systeme, 'RACINE', self.d), mock.patch.object(certificats, 'lancer', side_effect=lancer), \
                mock.patch.object(certificats, 'famille', return_value='debian'), \
                mock.patch.object(certificats, 'est_nixos', return_value=False), \
                mock.patch.object(certificats, 'outil', return_value='/usr/sbin/update-ca-certificates'):
            os.makedirs(os.path.join(self.d, 'usr/local/share/ca-certificates'))
            a = certificats.Autorites()
            for ders in ([b'\x00', self.ca], [self.ca]):    # octet nul de certutil ignoré ; deuxième passage : rien ne change
                ctx = self.contexte(ders)
                a.appliquer(ctx)
                navigateurs.Navigateurs().appliquer(ctx)
                a.apres(ctx, self.f.changes_de('autorites'))
                self.f.changes.clear()
            crt = f'/usr/local/share/ca-certificates/linux-gpo/linux-gpo-{certificats.empreinte(self.ca)}.crt'
            with open(self.d + crt) as fh:
                self.assertEqual(certificats.lire_fichier(fh.read()), [self.ca])
            with open(self.d + navigateurs.FIREFOX) as fh:
                self.assertEqual(json.load(fh)['policies']['Certificates']['Install'], [crt])
            self.assertEqual(commandes, [['update-ca-certificates']])
            # autorité retirée de l’annuaire (passage suivant) : fichiers enlevés et magasin reconstruit
            from linux_gpo.fichiers import Fichiers
            self.f.sauver()
            self.f = Fichiers(self.f.dossier)
            ctx = self.contexte([])
            a.appliquer(ctx)
            changes = self.f.terminer()
            a.apres(ctx, [p for p, e in changes.items() if e == 'autorites'])
            self.assertFalse(os.path.exists(self.d + crt))
            self.assertEqual(commandes, [['update-ca-certificates']] * 2)

    def test_session_chrome(self):
        from types import SimpleNamespace
        from unittest import mock
        from linux_gpo.ext import certificats
        os.makedirs(os.path.join(self.d, 'etc/linux-gpo'))
        with open(os.path.join(self.d, 'etc/linux-gpo/autorites.pem'), 'w') as fh:
            fh.write(certificats.pem(self.ca))
        commandes = []
        lancer = lambda cmd, **k: commandes.append(cmd[:2] + cmd[-2:]) or SimpleNamespace(returncode=0, stdout='', stderr='')
        ctx = SimpleNamespace(f=self.f, simuler=False, noter=lambda e, t: None)
        with mock.patch.object(systeme, 'RACINE', self.d), mock.patch.object(certificats, 'lancer', side_effect=lancer), \
                mock.patch.object(certificats, 'outil', return_value='/usr/bin/certutil'), \
                mock.patch.dict(os.environ, {'HOME': self.d}):
            certificats.AutoritesSession().appliquer(ctx)
            nom = 'linux-gpo ' + certificats.empreinte(self.ca)
            self.assertEqual([c[:2] for c in commandes], [['certutil', '-N'], ['certutil', '-A']])
            self.assertEqual(self.f.memoire('autorites-session')['poses'], [nom])
            os.unlink(os.path.join(self.d, 'etc/linux-gpo/autorites.pem'))
            certificats.AutoritesSession().appliquer(ctx)
            self.assertEqual(commandes[-1], ['certutil', '-D', '-n', nom])


class ProfilBureau(unittest.TestCase):
    FX = {'methode': 'flatpak', 'paquet': 'org.mozilla.firefox'}
    PROFIL = {'version': 2, 'nom': 'Bureau RH',
              'apps': [{'id': 'std-firefox', 'nom': 'Firefox', 'type': 'appli', 'winget': 'Mozilla.Firefox',
                        'installateurs': [{'methode': 'native', 'paquet': 'firefox', 'distros': ['ubuntu', 'arch']},
                                          {'methode': 'native', 'paquet': 'firefox-esr', 'distros': ['debian']}, FX]},
                       {'id': 'std-vlc', 'nom': 'VLC', 'type': 'appli',
                        'installateurs': [{'methode': 'native', 'paquet': 'vlc', 'distros': ['debian', 'ubuntu', 'arch']},
                                          {'methode': 'flatpak', 'paquet': 'org.videolan.VLC'}]},
                       {'id': 'std-7zip', 'nom': '7-Zip', 'type': 'appli', 'installateurs': [{'methode': 'snap', 'paquet': '7zip'}]},
                       {'id': 'web-intranet', 'nom': 'Intranet', 'type': 'web', 'url': 'https://intranet.exemple.local'},
                       {'id': 'partage-rh', 'nom': 'Partage RH', 'type': 'partage', 'chemin': '\\\\dc01\\RH'},
                       {'id': '../x', 'nom': 'Mauvais', 'type': 'web', 'url': 'https://x'},
                       {'id': 'pirate', 'nom': 'Pirate', 'type': 'appli', 'installateurs': [{'methode': 'native', 'paquet': 'x; rm -rf /'}]}],
              'bureau': ['std-firefox', 'partage-rh', 'std-vlc', 'web-intranet', 'inconnue'],
              'barre': ['std-firefox', 'std-vlc', 'web-intranet'], 'installer': ['std-7zip'], 'fond': '../../etc/shadow'}

    def setUp(self):
        from linux_gpo.ext import profil
        self.p = profil
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.f = os.path.join(self.d, 'bureau.json')
        with open(self.f, 'w', encoding='utf-8') as fh:
            json.dump(self.PROFIL, fh)

    def test_affichage_du_fond(self):
        for valeur, attendu in ((0, 0), (3, 3), (5, 5), (6, 4), (-1, 4), ('2', 4), (True, 4), (None, 4)):
            with open(self.f, 'w', encoding='utf-8') as fh:
                json.dump({**self.PROFIL, 'fondStyle': valeur}, fh)
            self.assertEqual(self.p.charger(self.f)['fond_style'], attendu, valeur)
        a = {'apps': {}, 'bureau': [], 'barre': [], 'installer': [], 'fond': '/x/a.png', 'fond_style': 3,
             'fond_bande': {'mode': 'flou', 'couleur': '#112233'}}
        b = {**a, 'fond': '', 'fond_style': 0, 'fond_bande': {'mode': 'couleur', 'couleur': '#000000'}}
        r = self.p.fusionner([a, b])
        self.assertEqual((r['fond_style'], r['fond_bande']['mode']), (3, 'flou'))   # le style et les bandes suivent l’image
        for valeur, attendu in ((None, ('couleur', '#000000')), ({'mode': 'flou', 'couleur': '#ABCDEF'}, ('flou', '#abcdef')),
                                ({'mode': 'x', 'couleur': 'rouge'}, ('couleur', '#000000')), ('flou', ('couleur', '#000000'))):
            with open(self.f, 'w', encoding='utf-8') as fh:
                json.dump({**self.PROFIL, 'fondBande': valeur}, fh)
            charge = self.p.charger(self.f)['fond_bande']
            self.assertEqual((charge['mode'], charge['couleur']), attendu, valeur)

    def test_disposition(self):
        dispo = {'barre': {'position': 'gauche', 'taille': 'enorme', 'centree': True},
                 'icones': {'taille': 'grande', 'libre': True,
                            'positions': {'std-vlc': [0, 1], 'partage-rh': [0, 1], 'inconnue': [1, 1], 'web-intranet': [99, 0], 'std-firefox': [2, 0]}},
                 'theme': {'mode': 'sombre', 'accent': 'fuchsia'}, 'verrou': 'oui'}
        with open(self.f, 'w', encoding='utf-8') as fh:
            json.dump({**self.PROFIL, 'disposition': dispo}, fh)
        d = self.p.charger(self.f)['disposition']
        self.assertEqual(d['barre'], {'position': 'gauche', 'taille': '', 'centree': True})
        self.assertEqual(d['icones']['positions'], {'std-vlc': [0, 1], 'std-firefox': [2, 0]})   # une icône par case, sur le bureau
        self.assertEqual(d['icones']['taille'], 'grande')
        self.assertEqual(d['theme'], {'mode': 'sombre', 'accent': ''})
        self.assertFalse(d['verrou'])                                                            # vrai booléen seulement
        vide = self.p.disposition(None)
        self.assertEqual(self.p.fusionner_disposition([]), vide)
        a = {**vide, 'barre': {'position': 'haut', 'taille': 'petite', 'centree': None}, 'verrou': True}
        b = self.p.disposition({'barre': {'position': 'bas'}, 'theme': {'mode': 'clair'}})
        r = self.p.fusionner_disposition([a, b])
        self.assertEqual((r['barre']['position'], r['barre']['taille'], r['theme']['mode'], r['verrou']), ('bas', 'petite', 'clair', True))

    def test_disposition_appliquee_par_la_session(self):
        from linux_gpo.fichiers import Fichiers
        from unittest import mock
        from types import SimpleNamespace
        bureau = os.path.join(self.d, 'Bureau')
        dispo = {'barre': {'position': 'haut', 'taille': 'grande', 'centree': True}, 'theme': {'mode': 'sombre', 'accent': 'vert'},
                 'icones': {'taille': 'petite', 'libre': True, 'positions': {'web-intranet': [3, 2]}}, 'verrou': True}
        with open(self.f, 'w', encoding='utf-8') as fh:
            json.dump({**self.PROFIL, 'barre': [], 'installer': [], 'disposition': dispo}, fh)
        g = SimpleNamespace(guid='{11111111-2222-3333-4444-555555555555}')
        pol = SimpleNamespace(fichiers=lambda rel: [(g, self.f)] if rel == self.p.FICHIER else [], fichier=lambda *a: None)
        ctx = cli.Contexte(conf=Conf(domaine='exemple.local'), pol=pol, f=Fichiers(os.path.join(self.d, 'etat')), noms=None,
                           utilisateur='jdupont')
        scripts, commandes = [], []
        objet = lambda s: json.loads(s.split('var o = ', 1)[1].split(', n = 0;', 1)[0])

        def lancer(cmd, **k):
            commandes.append(cmd)
            return SimpleNamespace(returncode=0, stdout='', stderr='')
        with mock.patch.object(self.p, '_lanceurs', return_value={}), \
                mock.patch.object(self.p, 'dossier_bureau', return_value=bureau), \
                mock.patch.object(self.p, 'presente', return_value=True), \
                mock.patch.object(self.p, 'outil', side_effect=lambda n: n in ('plasmashell', 'kwriteconfig6')), \
                mock.patch.object(self.p, 'script_plasma', side_effect=lambda s, *a: scripts.append(s) or True), \
                mock.patch.object(self.p, 'lancer', side_effect=lancer), \
                mock.patch.object(self.p, 'chemin', return_value=os.path.join(self.d, 'absent')), \
                mock.patch('linux_gpo.ext.logiciels.gestionnaire', return_value=None):
            self.p.Profil().appliquer(ctx)
            o = objet(scripts[0])
            self.assertEqual((o['position'], o['hauteur'], o['centree'], o['icones'], o['verrou']), ('top', 56, True, 2, True))
            self.assertEqual(o['places'], [['linux-gpo-03-web-intranet.desktop', 3, 2]])
            self.assertIn(['plasma-apply-colorscheme', 'BreezeDark'], commandes)
            self.assertIn(['plasma-apply-colorscheme', '--accent-color', '#3a944a'], commandes)
            self.assertIn('plasma/allow_configure_when_locked', commandes[-1])
            self.assertEqual(commandes[-1][-1], 'false')
            relances = lambda: sum(c[:3] == ['systemctl', '--user', 'restart'] for c in commandes)
            self.assertEqual(relances(), 1)  # places nouvelles : bureau relancé pour les montrer
            self.assertEqual(o['grille'], [12, 6])
            self.p.Profil().appliquer(ctx)   # verrouillée : reposée à chaque passage, sans relancer le bureau
            self.assertEqual(len(scripts), 2)
            self.assertEqual(relances(), 1)
            with open(self.f, 'w', encoding='utf-8') as fh:
                json.dump({**self.PROFIL, 'barre': [], 'installer': [], 'disposition': {**dispo, 'verrou': False}}, fh)
            self.p.Profil().appliquer(ctx)   # verrou retiré : déverrouillage, puis plus rien tant que le profil ne change pas
            self.assertIs(objet(scripts[2])['verrou'], False)
            self.assertEqual(commandes[-1][-1], '--delete')
            self.p.Profil().appliquer(ctx)
            self.assertEqual(len(scripts), 3)

    def test_github_derniere_version(self):
        from linux_gpo.ext import logiciels
        noms = ['SHA256SUMS.txt', 'x-1-linux-aarch64.deb', 'x-1-linux-x86_64.deb', 'x-1-linux-x86_64.AppImage', 'x-1-linux-x86_64.rpm']
        self.assertEqual(logiciels.choisir_fichier(noms, 'apt', 'x86_64'), 'x-1-linux-x86_64.deb')
        self.assertEqual(logiciels.choisir_fichier(noms, 'apt', 'aarch64'), 'x-1-linux-aarch64.deb')
        self.assertIsNone(logiciels.choisir_fichier(noms, 'pacman', 'x86_64'))        # pas de .pkg.tar.zst
        self.assertIsNone(logiciels.choisir_fichier(noms, 'dnf', 'x86_64'))
        versions = ['p_1_amd64-bookworm.deb', 'p_1_amd64-noble.deb', 'p_1_amd64.deb']
        self.assertEqual(logiciels.choisir_fichier(versions, 'apt', 'x86_64', ('noble', '2404')), 'p_1_amd64-noble.deb')
        self.assertEqual(logiciels.choisir_fichier(versions, 'apt', 'x86_64', ('trixie', '13')), 'p_1_amd64.deb')   # générique avant une autre version
        self.assertEqual(logiciels.choisir_fichier(['a.deb', 'b-i386.deb'], 'apt', 'x86_64'), 'a.deb')
        self.assertIsNone(logiciels.choisir_fichier(['../x.deb'], 'apt', 'x86_64'))     # nom de fichier suspect
        self.assertFalse(logiciels.DEPOT.match('a/b/c') or logiciels.DEPOT.match('a b/c') or logiciels.DEPOT.match('../x'))
        code, message = logiciels.installer_github('apt', 'pas un dépôt')
        self.assertEqual(code, 1)
        self.assertEqual(logiciels.installer_github('dnf', 'a/b')[0], 1)

    def test_installateur_github_dans_un_profil(self):
        profil = {**self.PROFIL, 'apps': [{'id': 'deckcraft', 'nom': 'deckcraft', 'type': 'appli',
                                           'installateurs': [{'methode': 'github', 'paquet': 'storytold/deckcraft', 'distros': ['debian']},
                                                             {'methode': 'github', 'paquet': 'pas un depot'}]}]}
        with open(self.f, 'w', encoding='utf-8') as fh:
            json.dump(profil, fh)
        app = self.p.charger(self.f)['apps']['deckcraft']
        self.assertEqual([i['paquet'] for i in app['installateurs']], ['storytold/deckcraft'])
        self.assertEqual(self.p.choisir(app, 'debian', 'apt')['methode'], 'github')
        self.assertIsNone(self.p.choisir(app, 'debian', 'dnf'))     # ni .deb ni .pkg.tar.zst
        flat = {**app, 'installateurs': [*app['installateurs'], {'methode': 'flatpak', 'paquet': 'org.x.Y', 'classic': False, 'distros': []}]}
        self.assertEqual(self.p.choisir(flat, 'debian', 'apt')['methode'], 'flatpak')   # GitHub en dernier

    def test_attribut_nixos_ignore_et_repli_sur_l_installateur_suivant(self):
        profil = {**self.PROFIL, 'apps': [{'id': 'pdfcraft', 'nom': 'PdfCraft', 'type': 'appli', 'installateurs': [
            {'methode': 'native', 'paquet': 'unstable.pdfcraft', 'distros': []},                 # attribut nixpkgs, sans distribution
            {'methode': 'native', 'paquet': 'pdfcraft', 'distros': ['nixos']},                    # distribution inconnue de l’agent
            {'methode': 'snap', 'paquet': 'pdfcraft', 'distros': ['ubuntu']},
            {'methode': 'github', 'paquet': 'storytold/pdfcraft', 'distros': ['debian', 'ubuntu', 'arch']}]}]}
        with open(self.f, 'w', encoding='utf-8') as fh:
            json.dump(profil, fh)
        app = self.p.charger(self.f)['apps']['pdfcraft']
        self.assertEqual([(i['methode'], i['paquet']) for i in app['installateurs']], [('snap', 'pdfcraft'), ('github', 'storytold/pdfcraft')])
        self.assertEqual([i['methode'] for i in self.p.candidats(app, 'debian', 'apt')], ['github'])
        self.assertEqual([i['methode'] for i in self.p.candidats(app, 'ubuntu', 'apt')], ['snap', 'github'])
        # le premier installateur échoue : le suivant est essayé
        deux = {'id': 'x', 'nom': 'X', 'type': 'appli', 'installateurs': [
            {'methode': 'native', 'paquet': 'x', 'classic': False, 'distros': []}, {'methode': 'github', 'paquet': 'a/x', 'classic': False, 'distros': []}]}
        essais = []

        def tour(ctx, ext, g, choix):
            essais.extend(i['methode'] for i in choix.values())
            return ([k for k, i in choix.items() if i['methode'] == 'github'], {k: 'introuvable' for k, i in choix.items() if i['methode'] == 'native'})

        class Ctx:
            simuler = False

            def noter(self, *a):
                pass
        sauve = (self.p.presente, self.p.distribution, self.p._installer_tour)
        self.addCleanup(lambda: [setattr(self.p, n, v) for n, v in zip(('presente', 'distribution', '_installer_tour'), sauve)])
        self.p.presente, self.p.distribution, self.p._installer_tour = (lambda a, g: False), (lambda: 'debian'), tour
        from linux_gpo.ext import logiciels
        sauve_g = logiciels.gestionnaire
        self.addCleanup(setattr, logiciels, 'gestionnaire', sauve_g)
        logiciels.gestionnaire = lambda: 'apt'
        faites, echecs = self.p.installer_apps(Ctx(), 'profil', [{**deux, 'installateurs': [{**i, 'distros': []} for i in deux['installateurs']]}])
        self.assertEqual((faites, echecs, essais), (['x'], {}, ['native', 'github']))

    def test_nouvel_essai_si_les_installateurs_changent(self):
        app = {'installateurs': [{'methode': 'native', 'paquet': 'unstable.pdfcraft', 'classic': False, 'distros': []}]}
        corrige = {'installateurs': [{'methode': 'github', 'paquet': 'storytold/pdfcraft', 'classic': False, 'distros': []}]}
        t = 1_000_000.0
        essai = [t, self.p.signature(app)]
        self.assertFalse(self.p.a_redemander(app, essai, t + 60))                    # échec récent : on attend
        self.assertTrue(self.p.a_redemander(app, essai, t + self.p.NOUVEL_ESSAI + 1))
        self.assertTrue(self.p.a_redemander(corrige, essai, t + 60))                 # profil corrigé : tout de suite
        self.assertTrue(self.p.a_redemander(app, t, t + 60))                         # mémoire d’une version précédente
        self.assertTrue(self.p.a_redemander(app, None, t))

    def test_lecture_et_choix_de_l_installateur(self):
        p = self.p.charger(self.f)
        self.assertEqual(sorted(p['apps']), ['partage-rh', 'pirate', 'std-7zip', 'std-firefox', 'std-vlc', 'web-intranet'])
        self.assertEqual(p['apps']['pirate']['installateurs'], [])   # nom de paquet invalide : ignoré
        self.assertEqual(p['fond'], '')                               # chemin hors du dossier du profil : refusé
        self.assertEqual(p['fond_style'], 4)                          # sans affichage indiqué : remplir
        self.assertEqual(p['barre'], ['std-firefox', 'std-vlc'])      # seules des applications s’épinglent
        self.assertEqual(p['bureau'], ['std-firefox', 'partage-rh', 'std-vlc', 'web-intranet'])
        self.assertEqual(self.p.utiles(p), ['std-firefox', 'std-vlc', 'std-7zip'])
        ff = p['apps']['std-firefox']
        self.assertEqual(self.p.choisir(ff, 'debian', 'apt')['paquet'], 'firefox-esr')   # paquet de la distribution d’abord
        self.assertEqual(self.p.choisir(ff, 'ubuntu', 'apt')['paquet'], 'firefox')
        self.assertEqual(self.p.choisir(ff, None, 'dnf')['methode'], 'flatpak')          # distribution inconnue : Flatpak
        self.assertEqual(self.p.choisir(ff, 'debian', None)['methode'], 'flatpak')       # pas de gestionnaire de paquets
        self.assertIsNone(self.p.choisir(p['apps']['std-7zip'], 'arch', 'pacman'))        # Snap : pas sous Arch
        self.assertEqual(self.p.unc_vers_smb('\\\\dc01\\RH\\Docs', 'exemple.local'), 'smb://dc01.exemple.local/RH/Docs')

    def test_application_deja_la_autrement(self):
        from unittest import mock
        appli = os.path.join(self.d, 'apps')
        ecrire(appli, 'libreoffice-startcenter.desktop', '[Desktop Entry]\nType=Application\nName=LibreOffice\nExec=libreoffice\n')
        lo = {'id': 'app-lo', 'nom': 'LibreOffice', 'type': 'appli', 'installateurs': [{'methode': 'flatpak', 'paquet': 'org.libreoffice.LibreOffice'}]}
        self.p._systeme = None
        with mock.patch.object(self.p, '_lanceurs', return_value={'libreoffice-startcenter': os.path.join(appli, 'libreoffice-startcenter.desktop')}):
            self.assertTrue(self.p.presente(lo, None))   # paquet de la distribution : pas de Flatpak en plus
            self.assertFalse(self.p.presente({**lo, 'nom': 'GIMP'}, None))
        self.p._systeme = None

    def test_session(self):
        from unittest import mock
        from types import SimpleNamespace
        from linux_gpo.fichiers import Fichiers
        appli = os.path.join(self.d, 'apps')
        ecrire(appli, 'firefox.desktop', '[Desktop Entry]\nType=Application\nName=Firefox\nExec=firefox\n')
        bureau = os.path.join(self.d, 'Bureau')
        g = SimpleNamespace(guid='{11111111-2222-3333-4444-555555555555}')
        pol = SimpleNamespace(fichiers=lambda rel: [(g, self.f)] if rel == self.p.FICHIER else [], fichier=lambda *a: None)
        ctx = cli.Contexte(conf=Conf(domaine='exemple.local'), pol=pol, f=Fichiers(os.path.join(self.d, 'etat')), noms=None,
                           utilisateur='jdupont')
        epingles, installees = [], set()
        demande = mock.Mock(side_effect=lambda c, s, a, **k: installees.update(['std-vlc']) or {'installees': ['std-vlc'], 'echecs': {'std-7zip': 'snapd absent'}})
        ecrire(appli, 'vlc.desktop', '[Desktop Entry]\nType=Application\nName=VLC\nExec=vlc\n')
        lanceurs = {'firefox': os.path.join(appli, 'firefox.desktop'), 'vlc': os.path.join(appli, 'vlc.desktop')}
        with mock.patch.object(self.p, '_lanceurs', return_value=lanceurs), \
                mock.patch.object(self.p, 'dossier_bureau', return_value=bureau), \
                mock.patch.object(self.p, 'presente', side_effect=lambda a, g: a['id'] == 'std-firefox' or a['id'] in installees), \
                mock.patch.object(self.p, 'demander_installation', demande), \
                mock.patch.object(self.p, 'outil', side_effect=lambda n: n == 'plasmashell'), \
                mock.patch.object(self.p, 'epingler_plasma', side_effect=lambda u: epingles.append(u) or True), \
                mock.patch.object(self.p, 'chemin', return_value=os.path.join(self.d, 'absent')), \
                mock.patch('linux_gpo.ext.logiciels.gestionnaire', return_value=None):
            self.p.Profil().appliquer(ctx)
            ctx.f.terminer()
            self.assertEqual(demande.call_args[0][1:], ([g.guid], ['std-vlc', 'std-7zip']))
            self.assertEqual(sorted(os.listdir(bureau)), ['linux-gpo-00-std-firefox.desktop', 'linux-gpo-01-partage-rh.desktop',
                                                          'linux-gpo-02-std-vlc.desktop', 'linux-gpo-03-web-intranet.desktop'])
            self.assertEqual(epingles, [['file://' + lanceurs['firefox'], 'file://' + lanceurs['vlc']]])
            self.assertIn('installation impossible — snapd absent', '\n'.join(ctx.rapport['profil']))
            self.p.Profil().appliquer(ctx)  # même profil : épingles déjà posées, l’utilisateur garde ses changements
            self.assertEqual(len(epingles), 1)
            self.assertEqual(demande.call_count, 1)  # 7-Zip en échec : pas redemandée tout de suite
        with open(os.path.join(bureau, 'linux-gpo-01-partage-rh.desktop')) as fh:
            self.assertIn('URL=smb://dc01.exemple.local/RH', fh.read())

    def test_demandes_et_resultat(self):
        from unittest import mock
        from types import SimpleNamespace
        racine = os.path.join(self.d, 'racine')
        systeme.RACINE = racine
        self.addCleanup(setattr, systeme, 'RACINE', '')
        d = racine + self.p.DEMANDES
        os.makedirs(d)
        guid = '{AAAAAAAA-2222-3333-4444-555555555555}'
        ecrire(d, f'{os.getuid()}.json', json.dumps({'sources': [guid], 'apps': ['std-vlc', 'outil-pirate']}))
        ecrire(d, f'{os.getuid() + 1}.json', '{}')  # déposé au nom d’un autre utilisateur : supprimé
        res = self.p.ApplicationsProfils._demandes()
        self.assertEqual([(u, x['apps']) for _, u, x in res], [(os.getuid(), ['std-vlc', 'outil-pirate'])])

        # le service relit le profil dans SYSVOL : seule VLC (choisie par l’administrateur) est installée
        class Annuaire:
            def chercher(s, *a, **k):
                return [{'gpcfilesyspath': [b'\\\\exemple.local\\SysVol\\exemple.local\\Policies\\' + guid.encode()]}]

            def copier_fichier(s, unc, dest):
                shutil.copyfile(self.f, dest)
        resultats = os.path.join(self.d, 'resultats')
        ctx = SimpleNamespace(annuaire=Annuaire(), conf=Conf(domaine='exemple.local'), simuler=False, rapport={},
                              noter=lambda e, t: None)
        with mock.patch.object(self.p, 'installer_apps', return_value=(['std-vlc'], {})) as inst, \
                mock.patch.object(self.p, 'RESULTATS', resultats):
            self.p.ApplicationsProfils().appliquer(ctx)
        self.assertEqual([a['id'] for a in inst.call_args[0][2]], ['std-vlc'])
        with open(os.path.join(resultats, f'{os.getuid()}.json')) as fh:
            self.assertEqual(json.load(fh)['installees'], ['std-vlc'])
        self.assertEqual(os.listdir(d), [])


class Laps(unittest.TestCase):
    DN = 'CN=PC01,CN=Computers,DC=exemple,DC=local'

    def setUp(self):
        from linux_gpo.fichiers import Fichiers
        from linux_gpo.ext import laps
        self.l = laps
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.f = Fichiers(os.path.join(self.d, 'etat'))

    def contexte(self, valeurs, expiration=None, ecriture=None):
        from types import SimpleNamespace
        objet = {'dn': self.DN, **({'ms-mcs-admpwdexpirationtime': [expiration.encode()]} if expiration else {})}
        ecrits = []

        class Annuaire:
            def chercher(self, base, filtre, attrs=None, portee='base'):
                return [objet] if 'PC01$' in filtre else []

            def modifier(self, dn, v):
                if ecriture:
                    raise ecriture
                ecrits.append((dn, dict(v)))
        pol = SimpleNamespace(valeur=lambda cle, nom: valeurs.get(nom) if cle == self.l.K else None)
        ctx = SimpleNamespace(pol=pol, annuaire=Annuaire(), conf=SimpleNamespace(base='DC=exemple,DC=local', compte='PC01$'),
                              f=self.f, simuler=False, rapport={}, noter=lambda e, t: ctx.rapport.setdefault(e, []).append(t))
        return ctx, ecrits

    def test_mot_de_passe(self):
        for longueur, complexite in ((8, 1), (14, 3), (64, 4)):
            p = self.l.generer(longueur, complexite)
            self.assertEqual(len(p), longueur)
            self.assertTrue(any(c.isdigit() for c in p) if complexite >= 3 else not any(c.isdigit() for c in p))
            self.assertFalse(set(p) & set('"\'\\: '))
        t = 1_800_000_000.0
        self.assertAlmostEqual(self.l.depuis_filetime(self.l.vers_filetime(t)), t, places=3)
        self.assertTrue(self.l.a_renouveler(None, 30, t))
        self.assertTrue(self.l.a_renouveler(t - 1, 30, t))                       # expiré
        self.assertFalse(self.l.a_renouveler(t + 86400, 30, t))
        self.assertTrue(self.l.a_renouveler(t + 60 * 86400, 30, t))             # durée de vie raccourcie depuis
        self.assertIsNone(self.l.reglage(type('P', (), {'valeur': lambda s, k, n: None})()))

    def test_annuaire_d_abord_puis_le_poste(self):
        from unittest import mock
        from types import SimpleNamespace
        ctx, ecrits = self.contexte({'AdmPwdEnabled': 1, 'PasswordLength': 20, 'PasswordAgeDays': 7})
        commandes = []
        lancer = lambda cmd, entree=None, **k: commandes.append((cmd, entree)) or SimpleNamespace(returncode=0, stdout='', stderr='')
        with mock.patch.object(self.l, 'lancer', side_effect=lancer), mock.patch.object(self.l, 'est_nixos', return_value=False):
            self.l.Laps().appliquer(ctx)
        (dn, v), = ecrits
        mdp = v['ms-Mcs-AdmPwd']
        self.assertEqual((dn, len(mdp)), (self.DN, 20))
        self.assertAlmostEqual(self.l.depuis_filetime(v['ms-Mcs-AdmPwdExpirationTime']), __import__('time').time() + 7 * 86400, delta=60)
        self.assertEqual(commandes, [(['chpasswd'], f'root:{mdp}\n')])            # root par défaut, mot de passe par l’entrée standard
        self.assertNotIn(mdp, json.dumps(ctx.rapport) + json.dumps(self.f.memoire('laps')))   # ni dans le rapport, ni gardé
        # encore valable : rien ne change
        ctx2, ecrits2 = self.contexte({'AdmPwdEnabled': 1, 'PasswordAgeDays': 7}, v['ms-Mcs-AdmPwdExpirationTime'])
        with mock.patch.object(self.l, 'lancer', side_effect=lancer), mock.patch.object(self.l, 'est_nixos', return_value=False):
            self.l.Laps().appliquer(ctx2)
        self.assertEqual((ecrits2, len(commandes)), ([], 1))

    def test_annuaire_refuse_rien_ne_change_et_compte_dedie(self):
        from unittest import mock
        from types import SimpleNamespace
        from linux_gpo.systeme import ErreurAgent
        commandes = []
        lancer = lambda cmd, entree=None, **k: commandes.append(cmd) or SimpleNamespace(returncode=0, stdout='', stderr='')
        ctx, _ = self.contexte({'AdmPwdEnabled': 1}, ecriture=ErreurAgent('accès refusé'))
        with mock.patch.object(self.l, 'lancer', side_effect=lancer), mock.patch.object(self.l, 'est_nixos', return_value=False):
            self.l.Laps().appliquer(ctx)
        self.assertEqual(commandes, [])                                              # pas de chpasswd sans l’annuaire
        self.assertIn('mot de passe inchangé', ctx.rapport['laps'][-1])
        ctx, ecrits = self.contexte({'AdmPwdEnabled': 1, 'AdminAccountName': 'admin-local'})
        with mock.patch.object(self.l, 'lancer', side_effect=lancer), mock.patch.object(self.l, 'est_nixos', return_value=False), \
                mock.patch.object(self.l, '_existe', return_value=False), mock.patch.object(self.l, 'famille', return_value='debian'):
            self.l.Laps().appliquer(ctx)
        self.assertEqual(commandes[0][:1] + commandes[0][-3:], ['useradd', '-G', 'sudo', 'admin-local'])
        self.assertEqual(commandes[1], ['chpasswd'])
        ctx, ecrits = self.contexte({'AdmPwdEnabled': 1, 'AdminAccountName': 'Administrateur'})
        self.l.Laps().appliquer(ctx)
        self.assertEqual(ecrits, [])                                                 # nom Windows : refusé sous Linux


class Vpn(unittest.TestCase):
    DN = 'CN=PC01,CN=Computers,DC=exemple,DC=local'
    CLE_SERVEUR = 'hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo='

    def setUp(self):
        from linux_gpo.fichiers import Fichiers
        from linux_gpo.ext import vpn
        self.v = vpn
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.f = Fichiers(os.path.join(self.d, 'etat'))
        systeme.RACINE = self.d
        self.addCleanup(setattr, systeme, 'RACINE', '')

    def invitation(self, **k):
        return json.dumps({'v': 1, 'ip': '10.99.0.5', 'cle': self.CLE_SERVEUR, 'point': 'vpn.exemple.fr:51820',
                           'routes': ['10.99.0.0/24', '10.1.0.10/32'], 'dns': '10.1.0.10', 'controleur': '10.1.0.10',
                           'domaine': 'exemple.local', 'keepalive': 25, 'auto': True, **k})

    def contexte(self, objet):
        from types import SimpleNamespace
        ecrits = []

        class Annuaire:
            def chercher(self, base, filtre, attrs=None, portee='base'):
                return [objet] if 'PC01$' in filtre else []

            def modifier(self, dn, v):
                ecrits.append((dn, dict(v)))
                objet['msds-cloudextensionattribute20'] = [v[0][1].encode()]
        ctx = SimpleNamespace(annuaire=Annuaire(), conf=SimpleNamespace(base='DC=exemple,DC=local', compte='PC01$',
                              domaine='exemple.local', etat='/etat'), f=self.f, simuler=False, rapport={},
                              noter=lambda e, t: ctx.rapport.setdefault(e, []).append(t))
        return ctx, ecrits

    def test_cles_x25519(self):
        # RFC 7748, 6.1 : clé publique d’Alice
        privee = bytes.fromhex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
        self.assertEqual(self.v._x25519(privee).hex(), '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
        k = self.v.nouvelle_cle()
        self.assertRegex(k, self.v.CLE)
        self.assertRegex(self.v.cle_publique(k), self.v.CLE)

    def test_invitation_verifiee(self):
        self.assertEqual(self.v.lire_invitation(self.invitation())['routes'], ['10.99.0.0/24', '10.1.0.10/32'])
        for mauvais in ({'point': "x.fr:1;reboot"}, {'domaine': 'a\nb'}, {'controleur': "1.2.3.4' ; rm"}, {'cle': 'abc'},
                        {'routes': ['10.0.0.0/8\n[x]']}, {'v': 2}):
            with self.assertRaises(self.v.ErreurAgent):
                self.v.lire_invitation(self.invitation(**mauvais))

    def test_cle_publiee_puis_connexion(self):
        from unittest import mock
        objet = {'dn': self.DN, 'msds-cloudextensionattribute19': [self.invitation().encode()]}
        ctx, ecrits = self.contexte(objet)
        with mock.patch.object(self.v, 'outil', return_value='/usr/bin/nmcli'):
            self.v.Vpn().appliquer(ctx)
        (dn, v), = ecrits
        privee = open(os.path.join(self.d, 'etat', 'vpn.key')).read().strip()
        self.assertEqual((dn, v), (self.DN, {self.v.ATTR_CLE: 'wg ' + self.v.cle_publique(privee)}))
        self.assertEqual(os.stat(os.path.join(self.d, 'etat', 'vpn.key')).st_mode & 0o777, 0o600)
        self.assertNotIn(privee, json.dumps(ctx.rapport))
        self.assertEqual(set(self.f.demandes), {self.v.NM, self.v.REPARTITEUR})
        self.assertEqual(os.stat(self.d + self.v.NM).st_mode & 0o777, 0o600)
        # clé déjà publiée : rien n’est réécrit dans l’annuaire
        ctx2, ecrits2 = self.contexte(objet)
        with mock.patch.object(self.v, 'outil', return_value='/usr/bin/nmcli'):
            self.v.Vpn().appliquer(ctx2)
        self.assertEqual(ecrits2, [])
        texte = self.v.connexion_nm(self.v.lire_invitation(self.invitation()), privee, 'u')
        self.assertIn(f'[wireguard-peer.{self.CLE_SERVEUR}]', texte)
        self.assertIn('never-default=true', texte)
        self.assertIn('autoconnect=false', texte)

    def test_sans_invitation_rien(self):
        ctx, ecrits = self.contexte({'dn': self.DN})
        self.v.Vpn().appliquer(ctx)
        self.assertEqual((ecrits, self.f.demandes), ([], {}))


class FondEtProgression(unittest.TestCase):
    def test_fond_plasma_attend_plasmashell_et_signale_l_echec(self):
        from unittest import mock
        appels = []
        with mock.patch.object(systeme, 'session_plasma', return_value=True), \
                mock.patch.object(systeme, 'plasma_pret', return_value=False), \
                mock.patch.object(systeme, 'lancer', side_effect=lambda c, **k: appels.append(c)):
            self.assertFalse(systeme.fond_plasma('/f.png', 4))  # Plasma pas prêt : rien lancé, à retenter
        self.assertEqual(appels, [])
        with mock.patch.object(systeme, 'session_plasma', return_value=False):
            self.assertTrue(systeme.fond_plasma('/f.png', 4))  # pas de session Plasma : rien à faire

    def test_notification_de_progression(self):
        from unittest import mock
        from types import SimpleNamespace
        from linux_gpo.ext import profil
        self.assertEqual(profil._gv("l'appli \\ x"), "'l\\'appli \\\\ x'")
        envois = []

        def lancer(cmd, **k):
            envois.append(cmd)
            return SimpleNamespace(returncode=0, stdout='(uint32 7,)')
        apps = [{'id': 'a', 'nom': 'VLC'}, {'id': 'b', 'nom': 'GIMP'}]
        pretes = set()
        with mock.patch.object(profil, 'outil', return_value='/usr/bin/gdbus'), mock.patch.object(profil, 'lancer', lancer), \
                mock.patch.object(profil, 'presente', side_effect=lambda a, g: a['id'] in pretes):
            s = profil.Suivi(apps, None)
            self.assertEqual((s.id, envois[0][-2], envois[0][-1]), (7, "{'value': <int32 0>}", '0'))
            pretes.add('a')
            s.vu = 0
            s()
            self.assertIn('1 sur 2', envois[-1][-4])
            self.assertEqual((envois[-1][-7], envois[-1][-2]), ('7', "{'value': <int32 50>}"))  # même notification, mise à jour
            s.fin({'installees': ['a'], 'echecs': {'b': 'paquet introuvable'}})
            self.assertIn('Échec : GIMP', envois[-1][-4])
            self.assertEqual(envois[-1][-1], '-1')


    def test_places_reposees_quand_une_icone_arrive_ou_que_l_ecran_change(self):
        from unittest import mock
        from types import SimpleNamespace
        from linux_gpo.ext import profil
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        disp = profil.disposition({'icones': {'libre': True, 'positions': {'a': [0, 0], 'b': [1, 0]}}}, ['a', 'b'])
        p = {'disposition': disp, 'bureau': ['a', 'b']}
        ctx = SimpleNamespace(simuler=False, noter=lambda *a: None)
        mem, ecran, appels = {}, ['1920x1080'], []
        open(os.path.join(d, profil.nom_icone(0, 'a')), 'w').close()  # « b » pas encore installée
        with mock.patch.object(profil, 'outil', side_effect=lambda n: n == 'plasmashell'), \
                mock.patch.object(profil, 'ecrans_plasma', side_effect=lambda: ecran[0]), \
                mock.patch.object(profil, 'disposition_plasma', side_effect=lambda dd, pl, *a, **k: appels.append(([x[0] for x in pl], k)) or True):
            profil.Profil()._disposition(ctx, p, mem, d)
            profil.Profil()._disposition(ctx, p, mem, d)  # rien de changé : pas reposé
            self.assertEqual(len(appels), 1)
            open(os.path.join(d, profil.nom_icone(1, 'b')), 'w').close()
            profil.Profil()._disposition(ctx, p, mem, d)
            self.assertEqual(appels[-1], ([profil.nom_icone(0, 'a'), profil.nom_icone(1, 'b')], {'recharger': True}))
            ecran[0] = '1280x800'
            profil.Profil()._disposition(ctx, p, mem, d)
            self.assertEqual((len(appels), appels[-1][1]), (3, {'recharger': True}))


if __name__ == '__main__':
    unittest.main()
