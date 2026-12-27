"""One public update setting, independent deadlines and exact installed app scope."""
import hashlib
import itertools
import json
from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import compat
from gateway import updates as up
import wizard

ROOT = Path(__file__).resolve().parents[1]
NETWORK = compat.NETWORK_APPS


def profiles():
    for count in range(1, len(compat.BUILTINS)+1):
        for keys in itertools.combinations(compat.REGISTRY.keys, count):
            yield compat.REGISTRY.encode(keys), keys


class StoreUpdates(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.base = self.root/'current'
        self.base.mkdir()
        for attr,path in [('D',self.root),('C',self.base)]:
            p = patch.object(up,attr,path)
            p.start()
            self.addCleanup(p.stop)
        for flag in ('autoupdate','manager-auto'):
            (self.root/flag).touch()

    def archive(self, versions=None, corrupt=None):
        self.target = self.root/'UniFi-App-Store-1.7.10.zip'
        data = compat.BUNDLED_VERSIONS if versions is None else versions
        source = {
            'ucg.py': b'VERSION = "1.7.10"', 'install.sh': b'version=1.7.10',
            'compat.py': ('BUNDLED_VERSIONS = '+json.dumps(data)+'\nraise SystemExit(90)').encode(),
            'router.py': b'menu', 'gateway/open': b'open', 'gateway/manage': b'manage',
            'gateway/updates.py': b'updates', 'helper/ucg-arm64': (ROOT/'helper/ucg-arm64').read_bytes()[:64],
        }
        for group in compat.APP_TEMPLATES.values():
            for filename in group:
                source['gateway/'+filename] = ('updated '+filename).encode()
        with zipfile.ZipFile(self.target,'w') as archive:
            root = self.target.stem+'/'
            manifest = ''
            for name, body in source.items():
                manifest += hashlib.sha256(body).hexdigest()+'  '+name+'\n'
                archive.writestr(root+name,body if name!=corrupt else b'corrupt')
            archive.writestr(root+'SHA256SUMS',manifest)

    def installation(self, scope, keys):
        folder = self.root/('old-'+scope)
        files = {'components':scope,'architecture':'arm64','manage':'old','updates.py':'old',
                 'open':'old','ui/router.py':'old','ui/ucg.py':'old','ui/install.sh':'old',
                 'ui/compat.py':'old'}
        parts = ['UniFi Gateway 1.7.9','arm64']
        for key in keys:
            if key in NETWORK:
                parts.append('Local '+key+' 0.1.0')
            else:
                parts.append(up.KEYS[key]+'1.0.0')
                for file in up.NAMES[key]:
                    files[file] = 'original binary'
                if key=='adguard':
                    files['ucg-helper'] = 'old'
            for name in compat.APP_TEMPLATES[key]:
                files[('local/' if key in NETWORK else '')+name] = 'old'
        files['versions'] = ' · '.join(parts)+'\n'
        for name, body in files.items():
            f = folder/name
            f.parent.mkdir(parents=True,exist_ok=True)
            f.write_text(body)
        up.refresh_manifest(folder,files)
        return folder

    def test_two_digit_patch_updates_use_numeric_order(self):
        self.assertTrue(up.available('1.7.9','1.7.10'))
        self.assertFalse(up.available('1.7.10','1.7.9'))
        self.assertFalse(up.available('1.7.10','1.7.10'))

    def test_release_updates_all_and_only_installed_apps(self):
        self.archive()
        self.assertEqual(up.bundled_versions((ROOT/'compat.py').read_bytes()),compat.BUNDLED_VERSIONS)
        for scope, keys in profiles():
            with self.subTest(scope=scope):
                installed = self.installation(scope,keys)
                target = self.root/scope
                target.mkdir()
                up.stage_manager(installed,self.target,'1.7.10',target)
                files = up.inventory(target)
                self.assertEqual((target/'components').read_text(),scope)
                self.assertEqual({x for x in files if x.startswith('local/')},
                                 {'local/'+f for k in keys if k in NETWORK for f in compat.APP_TEMPLATES[k]})
                self.assertFalse(any(x.startswith(('init','apps/')) for x in files))
                versions = up.versions((target/'versions').read_text())
                for key in keys:
                    if key in NETWORK:
                        self.assertEqual(versions['local:'+key],compat.BUNDLED_VERSIONS[key])
                        for file in compat.APP_TEMPLATES[key]:
                            self.assertEqual((target/'local'/file).read_bytes(),(target/'ui/gateway'/file).read_bytes())
                    else:
                        for file in up.NAMES[key]:
                            self.assertEqual((target/file).read_text(),'original binary')
                up.inventory(installed)

    def test_reject_incomplete_downgraded_or_major_bundled_versions_and_bad_bytes(self):
        installed = self.installation('stopliga',('stopliga',))
        for i, (data,corrupt) in enumerate([({},None),({'stopliga':'0.0.1'},None),
                ({'stopliga':'1.0.0'},None),({'stopliga':'invalid'},None),
                (None,'gateway/stopliga.service'),(None,'gateway/stopliga.py')]):
            self.archive(data,corrupt)
            dest = self.root/str(i)
            dest.mkdir()
            with self.subTest(data=data,corrupt=corrupt), self.assertRaises(ValueError):
                up.stage_manager(installed,self.target,'1.7.10',dest)
            up.inventory(installed)
        for body in (b'',b'{}',b'BUNDLED_VERSIONS = {"a":"1.0.0","a":"1.1.0"}',
                     b'BUNDLED_VERSIONS = {}\nBUNDLED_VERSIONS = {}'):
            with self.assertRaises(ValueError):up.bundled_versions(body)

    def test_every_profile_has_one_switch_and_exact_24_hour_deadline(self):
        for scope,keys in profiles():
            with self.subTest(scope=scope), patch.object(up.time,'time',return_value=2000) as clock:
                (self.base/'components').write_text(scope)
                up.record(True,'ok')
                up.record(True,'ok',up.MANAGER_LOG)
                clock.return_value+=86399
                self.assertEqual(up.schedule(),1)
                clock.return_value+=1
                self.assertEqual(up.schedule(),'both' if set(keys)&up.NAMES.keys() else 'manager')
                facts=compat.Facts('arm64',{},set(),True,apps=scope,manager_updates=True,
                                   unified_updates=True,updates=True,manager_auto=True,app_auto=True)
                tools=wizard.store_actions(facts,True)
                self.assertEqual(tools[':automatic'],('Automatic updates · On',None))
                self.assertNotIn(':updates',tools)
                self.assertIn('manager',[action for _,action,_ in tools[':maintenance'][1]])
                facts.unified_updates=False
                self.assertNotIn(':automatic',wizard.store_actions(facts,False))

    def test_disabled_or_mixed_flags_do_not_contact_providers(self):
        (self.base/'components').write_text('adguard+headscale+movistar+stopliga')
        for flags in [('manager-auto',),('autoupdate',),('manager-auto','autoupdate')]:
            for flag in flags:(self.root/flag).unlink()
            with self.subTest(flags=flags),patch.object(up,'get') as fetch:
                self.assertEqual(up.schedule(),900)
                up.manager('manager-daily')
                up.check('daily')
                fetch.assert_not_called()
            for flag in flags:(self.root/flag).touch()

    def test_actual_switch_and_aliases_control_one_service_and_fail_closed(self):
        # Only the temporary directory and a simulated service manager are used here.
        source=(ROOT/'gateway/manage').read_text().replace('D=/data/ucg-fiber\n','D=$2\n')
        source=source.replace('exec 8>/run/ucg-fiber.updates.lock','exec 8>"$D/update.lock"')
        entry='\ncase "${1:-}" in\n    trial|exercise|'
        stub=r"""
UNITS=$D
lock(){ :; }
check_units(){ :; }
platform(){ :; }
verify_release(){ :; }
place(){ cp "$1" "$2"; }
flock(){ [[ $mode != busy ]]; }
mode=$3
systemctl(){
    echo "$*" >>"$D/events"
    [[ $1 != restart || $mode != fail ]]
}
"""
        self.assertIn(entry,source)
        source=source.replace(entry,stub+entry,1)
        (self.base/'components').write_text('movistar+stopliga')
        (self.root/'enabled').touch()
        for f in (self.root/'owner',self.base/'updates.service',self.root/'ucgf-updates.service'):f.write_text('# ucg-fiber-tools v1\n')
        for action,mode,expected in [('updates-off','ok',False),('updates-on','fail',False),
                ('manager-on','ok',True),('updates-off','busy',True),
                ('manager-off','ok',False),('updates-on','ok',True)]:
            result=sp.run(['bash','-s','--',action,str(self.root),mode],input=source,
                          capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode==0,mode=='ok',result.stdout+result.stderr)
            for flag in ('manager-auto','autoupdate'):
                self.assertEqual((self.root/flag).exists(),expected)
        events=(self.root/'events').read_text()
        self.assertEqual(events.count('restart ucgf-updates.service'),3)
        self.assertEqual(events.count('disable --now ucgf-updates.service'),3)
