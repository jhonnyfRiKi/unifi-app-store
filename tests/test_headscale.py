"""Test the Headscale server settings, devices and menus without accounts or network access."""
import contextlib
import io
import json
from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from unittest.mock import Mock,call,patch

import compat
import ucg
import wizard as w
from gateway import hs_options as hs
from test_options import HOST,facts

ACME=dict(url='https://vpn.example.com',mode='acme',address=HOST,port=10443,
          domain='tailnet.internal',email='me@example.com',proxy='')
PROXY=dict(ACME,mode='proxy',email='',proxy='10.24.0.9')
EXIT=['0.0.0.0/0','::/0']


def device(**kwargs):
    return dict(dict(id=4,name='nas',user='ana',online=True,addresses=['100.64.0.1'],
                     offered=['192.168.7.0/24',*EXIT],approved=[]),**kwargs)


def info(**kwargs):
    return dict(dict(state='Running',settings=ACME,users=[dict(id=1,name='ana')],nodes=[device()]),**kwargs)


class Settings(unittest.TestCase):
    def test_canonical_form(self):
        self.assertEqual(hs.validate(ACME),ACME)
        self.assertEqual(hs.validate(PROXY),PROXY)
        self.assertEqual(hs.validate(dict(ACME,url='https://VPN.example.com:443/',domain='Tailnet.Internal')),ACME)
        self.assertEqual(hs.validate(dict(PROXY,url='https://vpn.example.com:8443'))['url'],'https://vpn.example.com:8443')

    def test_reject_invalid_or_unsafe_values(self):
        for base,changes in (
                (ACME,(dict(url='http://vpn.example.com'),dict(url='https://10.0.0.1'),dict(url='https://vpn'),
                       dict(url='https://vpn.example.com/path'),dict(url='https://vpn.example.com\n'),
                       dict(url='https://a@vpn.example.com'),dict(url='https://vpn.example.com:8443'),
                       dict(url='https://vpn.tailnet.internal'),dict(url='https://tailnet.internal'),
                       dict(address='0.0.0.0'),dict(address='203.0.113.2'),dict(address='10.24.0.1/23'),
                       dict(port=443),dict(port=65536),dict(port='10443'),dict(port=True),dict(domain='local'),
                       dict(email='a b@example.com'),dict(proxy='10.24.0.9'),dict(mode='http'),dict(extra=''))),
                (PROXY,(dict(proxy=''),dict(proxy='8.8.8.8'),dict(proxy='10.24.0.0/24'),dict(email='me@example.com'),
                        dict(url='https://vpn.example.com:70000')))):
            for change in changes:
                with self.subTest(change=change),self.assertRaises(ValueError):hs.validate(dict(base,**change))
        for raw in (None,[],{},{'url':'https://vpn.example.com'}):
            with self.assertRaises(ValueError):hs.validate(raw)

    def test_saved_file_is_private_and_validated_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp)
            self.assertIsNone(hs.read_settings(state))
            hs.write_settings(state,ACME)
            path=state/'settings.json'
            self.assertEqual(hs.read_settings(state),ACME)
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            path.write_text(json.dumps(dict(ACME,address='0.0.0.0')))
            with self.assertRaises(ValueError):hs.read_settings(state)
            hs.write_settings(state,None)
            self.assertEqual(list(state.iterdir()),[])
            path.symlink_to('/etc/hosts')
            for action in (lambda:hs.read_settings(state),lambda:hs.write_settings(state,ACME)):
                with self.assertRaises(ValueError):action()

    def test_no_public_listener_without_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            config=hs.render(None,Path(tmp),Path(tmp),False)
            self.assertEqual(config['listen_addr'],'127.0.0.1:0')
            self.assertEqual(config['trusted_proxies'],[])
            self.assertFalse(any(key.startswith(('tls_','acme_')) for key in config))
            for settings in (None,ACME,PROXY):
                config=hs.render(settings,Path(tmp),Path(tmp),False)
                self.assertEqual(config['metrics_listen_addr'],'')
                self.assertTrue(config['grpc_listen_addr'].startswith('127.0.0.1:'))
                self.assertEqual(config['unix_socket_permission'],'0700')
                self.assertFalse(config['logtail']['enabled'])
                self.assertEqual(config['derp']['urls'],[])
                self.assertTrue(Path(config['derp']['paths'][0]).is_file())
            self.assertEqual(config['trusted_proxies'],['10.24.0.9/32'])

    def test_automatic_certificate_and_optional_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            state=Path(tmp)
            config=hs.render(ACME,state,state,True)
            self.assertEqual((config['listen_addr'],config['tls_letsencrypt_hostname'],config['tls_letsencrypt_challenge_type']),
                             (HOST+':10443','vpn.example.com','TLS-ALPN-01'))
            self.assertEqual((config['derp']['urls'],config['derp']['paths']),([hs.DERP],[]))
            self.assertEqual(config['policy']['path'],'')
            (state/'policy.hujson').write_text('{}')
            self.assertEqual(hs.render(ACME,state,state,True)['policy']['path'],str(state/'policy.hujson'))

    def test_start_writes_a_private_configuration(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(hs,'relay_map_available',return_value=False):
            hs.prepare(Path(tmp),Path(tmp))
            path=Path(tmp)/'headscale.json'
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            self.assertEqual(json.loads(path.read_text())['listen_addr'],'127.0.0.1:0')


class Service(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d=Path(tmp.name)
        (self.d/'hs').mkdir()
        self.out=io.StringIO()
        for item in (contextlib.redirect_stdout(self.out),patch.object(hs,'D',self.d),patch.object(hs.time,'sleep')):
            item.__enter__()
            self.addCleanup(item.__exit__,None,None,None)

    def test_errors_are_explained_without_internal_details(self):
        def reply(code,out='',err=''):
            return patch.object(hs.sp,'run',return_value=sp.CompletedProcess([],code,out,err))
        with reply(0,'[{"id":1}]') as run:
            self.assertEqual(hs.hs('users','list'),[{'id':1}])
            self.assertEqual(run.call_args.args[0][-2:],['--output','json'])
        for text,message in (('creating user: rpc error: code = Internal desc = UNIQUE constraint failed: users.name','already exists'),
                             ('x: node not found in registration cache','expired'),('connecting to headscale: /run/hs.sock','did not answer'),
                             ('bad\x1b[31m','did not answer'),('rpc error: code = NotFound desc = other','request · other')):
            with self.subTest(text=text),reply(1,'',json.dumps({'error':text})),self.assertRaisesRegex(ValueError,message):
                hs.hs('users','create','ana')
        for code,out,err in ((0,'not json',''),(1,'','panic'),(1,'','[]'),(1,'','{"error":7}')):
            with reply(code,out,err),self.assertRaisesRegex(ValueError,'did not answer'):hs.hs('health')

    def test_failed_settings_restore_the_previous_ones(self):
        hs.write_settings(self.d/'hs',ACME)
        wanted=dict(ACME,port=10444)
        for replies,message in (([ValueError('no'),None],'Previous settings restored'),
                                ([ValueError('no'),ValueError('no')],'Rollback unconfirmed')):
            with patch.object(hs,'check_listener'),patch.object(hs,'restart',side_effect=replies) as restart:
                with self.assertRaisesRegex(ValueError,message):hs.apply(wanted)
            self.assertEqual(restart.call_args_list,[call(wanted),call(ACME)])
            self.assertEqual(hs.read_settings(self.d/'hs'),ACME)

    def test_apply_repeat_and_turn_off(self):
        with patch.object(hs,'check_listener') as check,patch.object(hs,'restart') as restart:
            hs.apply(ACME)
            hs.apply(ACME)
            restart.assert_called_once_with(ACME)
            hs.apply(None)
            self.assertIsNone(hs.read_settings(self.d/'hs'))
            self.assertEqual(check.call_count,2)
            check.side_effect=ValueError('Port in use')
            with self.assertRaisesRegex(ValueError,'Port in use'):hs.apply(ACME)
            self.assertIsNone(hs.read_settings(self.d/'hs'))
            self.assertEqual(restart.call_count,2)
        self.assertIn('Users and devices were kept',self.out.getvalue())

    def test_listener_needs_one_matching_lan(self):
        for output,ok in (('br0 10.24.0.1/23\n',True),('br4 172.30.0.17/28\n',False),
                          ('br0 10.24.0.1/23\nbr9 10.24.0.1/24\n',False)):
            with self.subTest(output=output),patch.object(hs.sp,'run',return_value=sp.CompletedProcess([],0,output,'')), \
                    patch.object(hs.socket,'socket') as probe:
                if ok:
                    hs.check_listener(ACME,None)
                    probe.return_value.__enter__.return_value.bind.assert_called_once_with((HOST,10443))
                    probe.return_value.__enter__.return_value.bind.side_effect=OSError(hs.errno.EADDRINUSE,'x')
                    with self.assertRaisesRegex(ValueError,'10443 is in use'):hs.check_listener(ACME,None)
                    hs.check_listener(dict(ACME,email=''),ACME)
                else:
                    with self.assertRaisesRegex(ValueError,'exactly one LAN'):hs.check_listener(ACME,None)

    def test_one_time_key_needs_a_public_address_and_a_known_user(self):
        with patch.object(hs,'hs') as run:
            with self.assertRaisesRegex(ValueError,'public address first'):hs.add_key('ana')
            run.assert_not_called()
            hs.write_settings(self.d/'hs',ACME)
            run.side_effect=[[{'id':3,'name':'ana'}],{'key':'hskey-auth-'+'a'*40}]
            hs.add_key('ana')
            self.assertEqual(run.call_args,call('preauthkeys','create','--user','3','--expiration','1h'))
            self.assertEqual(ucg.hs_key(self.out.getvalue())['url'],ACME['url'])
            run.side_effect=[[{'id':3,'name':'ana'}]]
            with self.assertRaisesRegex(ValueError,'does not exist'):hs.add_key('luis')

    def test_users_and_codes_are_validated_before_the_request(self):
        with patch.object(hs,'hs') as run:
            for name in ('','a','Ana','--all','a b','ana;id','1ana'):
                with self.assertRaises(ValueError):hs.add_user(name)
            for code in ('','abc','hskey-authreq-short','hskey-authreq-abcdefghijk;id','--user'):
                with self.assertRaises(ValueError):hs.register('ana',code)
            for value in ('0','-1','1 2','x'):
                with self.assertRaises(ValueError):hs.remove(value)
            run.assert_not_called()

    def test_routes_must_be_offered_and_confirmed(self):
        def answers(approved):
            raw=dict(id=4,given_name='nas',user={'name':'ana'},available_routes=['192.168.7.0/24',*EXIT])
            state=[]
            def run(*args):
                if args[1]=='approve-routes':state[:]=approved
                else:return [dict(raw,approved_routes=list(state))]
            return patch.object(hs,'hs',side_effect=run)
        with answers(EXIT) as run:
            for routes in ('192.168.8.0/24','0.0.0.0/0'):
                with self.assertRaises(ValueError):hs.approve('4',routes)
            self.assertFalse(any('approve-routes' in c.args for c in run.call_args_list))
            hs.approve('4',','.join(EXIT))
            with self.assertRaisesRegex(ValueError,'unconfirmed'):hs.approve('4','192.168.7.0/24')
        with answers([]) as run:
            hs.approve('4','')
            self.assertIn(call('nodes','approve-routes','--identifier','4','--routes',''),run.call_args_list)

    def test_report_matches_the_client_and_hides_the_email(self):
        hs.write_settings(self.d/'hs',ACME)
        rows=[dict(id=4,given_name='nas\n',user={'name':'ana'},online=True,ip_addresses=['100.64.0.1'],
                   available_routes=None,machine_key='SECRET')]
        with patch.object(hs,'healthy',return_value=True), \
                patch.object(hs,'hs',side_effect=lambda *a:rows if a[0]=='nodes' else [{'id':1,'name':'ana'}]):
            hs.report()
        shown=ucg.hs_info(self.out.getvalue())
        self.assertEqual((shown['state'],shown['settings']['email'],shown['nodes'][0]['name']),('Running','','nas'))
        for secret in ('SECRET','me@example.com'):self.assertNotIn(secret,self.out.getvalue())
        with patch.object(hs,'healthy',return_value=False),patch.object(hs,'hs') as run:
            self.assertEqual(hs.info(),dict(state='Unavailable',settings=ACME,users=[],nodes=[]))
            run.assert_not_called()

    def test_unknown_actions_do_nothing(self):
        for args in ([],['other'],['hs-user'],['hs-off','x'],['hs-key','a','b']):
            with self.assertRaisesRegex(ValueError,'Unknown'):hs.main(args)


class Client(unittest.TestCase):
    def test_reject_unexpected_answers(self):
        self.assertEqual(ucg.hs_info(json.dumps(info())),info())
        for bad in ([],dict(info(),extra=1),info(state='Other'),info(users=[{'id':'1','name':'ana'}]),
                    info(nodes=[device(name='a\x1b[2J')]),info(nodes=[device(offered=['x'])]),
                    info(nodes=[device(addresses=['1'])]),info(settings=dict(ACME,address='0.0.0.0'))):
            with self.subTest(bad=bad),self.assertRaises(ValueError):ucg.hs_info(json.dumps(bad))
        good=dict(url=ACME['url'],key='k'*40)
        for bad in ([],dict(good,key='a b'*20),dict(good,url='https://x.example;id'),dict(good,url='http://x.example'),{'key':'k'*40}):
            with self.assertRaises(ValueError):ucg.hs_key(json.dumps(bad))

    def test_no_32_bit_build(self):
        self.assertNotIn('headscale',str(compat.artifacts('arm')))
        with self.assertRaisesRegex(ValueError,'32-bit'):compat.check_available('arm','both')
        compat.check_available('arm','adguard')
        for arch in ('arm64','amd64'):compat.check_available(arch,'both')

    def test_commands_send_validated_arguments(self):
        with patch.object(ucg,'execute') as execute:
            ucg.main(['hs-options','--url',ACME['url'],'--address',HOST])
            action,args=execute.call_args.args[1:3]
            self.assertEqual(action,'hs-options')
            self.assertEqual(json.loads(args[0]),dict(ACME,email=''))
            ucg.main(['hs-routes','4','--route','::/0','--route','0.0.0.0/0'])
            self.assertEqual(execute.call_args.args[1],'hs-routes')
            self.assertEqual(execute.call_args.args[2][0],'4')
            execute.reset_mock()
            for args in (['hs-user','a;id'],['hs-key','--all'],['hs-remove','x'],['hs-register','ana','code'],
                         ['hs-routes','4','--route','no']):
                with self.subTest(args=args),patch('sys.stderr',io.StringIO()),self.assertRaises((ValueError,SystemExit)):
                    ucg.main(args)
            execute.assert_not_called()


class Rollback(unittest.TestCase):
    def test_restore_replaces_the_whole_state_or_nothing(self):
        source=ucg.manager_source().decode().split('\ncase "${1:-}" in\n    trial|exercise|',1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            state=d/'hs'
            state.mkdir()
            (state/'db.sqlite').write_text('old')
            (state/'noise_private.key').write_text('identity')
            def run(body):
                return sp.run(['bash','-c',source+'\nD=$1\n'+body,'test',tmp],text=True,capture_output=True,timeout=10)
            self.assertEqual(run('hs_backup "$D/hs.tar"').returncode,0)
            (state/'db.sqlite').write_text('migrated')
            (state/'db.sqlite-wal').write_text('newer schema')
            (d/'hs-new.interrupted').mkdir()
            result=run('hs_restore "$D/hs.tar"')
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual({p.name:p.read_text() for p in state.iterdir()},{'db.sqlite':'old','noise_private.key':'identity'})
            self.assertEqual(sorted(p.name for p in d.iterdir()),['hs','hs.tar'])
            result=run('mkdir "$D/empty"; tar -C "$D/empty" -cf "$D/bad.tar" .; hs_restore "$D/bad.tar"')
            self.assertNotEqual(result.returncode,0)
            self.assertEqual((state/'db.sqlite').read_text(),'old')


class Menus(unittest.TestCase):
    def setUp(self):
        self.out=io.StringIO()
        capture=contextlib.redirect_stdout(self.out)
        capture.__enter__()
        self.addCleanup(capture.__exit__,None,None,None)

    def play(self,act,answers,replies):
        """Every test names the exact gateway calls, so an extra change fails."""
        run=Mock(side_effect=lambda name,*args:replies.get(name))
        with patch('builtins.input',side_effect=answers) as prompt:
            w.hs_menu(act,run,facts(),HOST)
        self.assertEqual(prompt.call_count,len(answers))
        return [c.args for c in run.call_args_list if c.args!=('hs-info',)]

    def test_status_shows_devices_and_pending_routes(self):
        self.assertEqual(self.play('hs-info',[],{'hs-info':info()}),[])
        text=self.out.getvalue()
        for part in ('4 · nas · ana','100.64.0.1','Network 192.168.7.0/24 · waiting','Exit node · waiting'):self.assertIn(part,text)
        self.assertEqual(self.play('hs-info',[],{'hs-info':info(state='NotConfigured',settings=None,nodes=[],users=[])}),[])
        self.assertIn('Only this gateway can reach the server',self.out.getvalue())

    def test_devices_need_the_public_address_first(self):
        self.assertEqual(self.play('hs-add',[],{'hs-info':info(state='NotConfigured',settings=None)}),[])
        self.assertIn('Set the public address first',self.out.getvalue())

    def test_add_with_a_key_or_a_browser_code(self):
        key=dict(url=ACME['url'],key='k'*40)
        self.assertEqual(self.play('hs-add',['1','1'],{'hs-info':info(),'hs-key':key}),[('hs-key','ana')])
        self.assertIn('tailscale up --login-server https://vpn.example.com --auth-key '+'k'*40,self.out.getvalue())
        code='hskey-authreq-abcdefghijklmnop'
        self.assertEqual(self.play('hs-add',['2','Bad','ana','luis','2','other','headscale auth register --auth-id '+code+' --user USERNAME'],
                                   {'hs-info':info()}),[('hs-user','luis'),('hs-register','luis',code)])

    def test_exit_node_is_approved_as_a_pair(self):
        self.assertEqual(self.play('hs-routes',['1','2','3'],{'hs-info':info()}),
                         [('hs-routes','4','--route','0.0.0.0/0','--route','::/0')])
        approved=info(nodes=[device(approved=['192.168.7.0/24'])])
        self.assertEqual(self.play('hs-routes',['1','1','3'],{'hs-info':approved}),[('hs-routes','4')])
        self.assertEqual(self.play('hs-routes',['1','1','1','3'],{'hs-info':approved}),[])
        self.assertEqual(self.play('hs-routes',[],{'hs-info':info(nodes=[device(offered=[])])}),[])

    def test_removal_and_turning_off_need_confirmation(self):
        with patch.object(w,'actions',side_effect=[False,True,False,True]),patch.object(w,'resume_menu'):
            self.assertEqual(self.play('hs-remove',['1'],{'hs-info':info()}),[])
            self.assertEqual(self.play('hs-remove',['1'],{'hs-info':info()}),[('hs-remove','4')])
            self.assertEqual(self.play('hs-off',[],{}),[])
            self.assertEqual(self.play('hs-off',[],{}),[('hs-off',)])

    def test_failures_never_look_like_success(self):
        with patch('builtins.input',side_effect=['1','2','hskey-authreq-abcdefghijklmnop']):
            w.hs_menu('hs-add',Mock(side_effect=[info(),sp.CalledProcessError(1,'x')]),facts(),HOST)
        self.assertIn('Not confirmed',self.out.getvalue())
        self.assertNotIn('Device approved',self.out.getvalue())
        with self.assertRaises(sp.CalledProcessError):
            w.hs_menu('hs-info',Mock(side_effect=sp.CalledProcessError(255,'ssh')),facts(),HOST)

    def test_unreachable_address_is_reported(self):
        run=Mock(side_effect=[False,True])
        with patch.object(w,'actions',return_value=True):w.hs_verify(run)
        self.assertEqual(run.call_count,2)
        self.assertLess(self.out.getvalue().index('could not open'),self.out.getvalue().index('valid certificate'))

    def test_change_keeps_answers_and_warns_devices(self):
        with patch.object(w,'actions',side_effect=[True,False]):
            calls=self.play('hs-setup',['','new.example.com','','','',''],{'hs-info':info()})
        self.assertEqual(calls,[('hs-options','--url','https://new.example.com','--mode','acme','--address',HOST,
                                 '--port','10443','--domain','tailnet.internal','--email','me@example.com')])
        self.assertIn('Existing devices keep the old address',self.out.getvalue())
        self.assertEqual(self.play('hs-setup',['']*6,{'hs-info':info()}),[])
        self.assertIn('No changes made',self.out.getvalue())


if __name__=='__main__':unittest.main()
