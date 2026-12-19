import datetime
import json
import logging
import os
import shlex
import shutil
import stat
import tempfile
from unittest import mock

import click
from click.testing import CliRunner

from kerbside_client import apiclient
from kerbside_client import main
from kerbside_client.tests.unit import base


# One timestamp used throughout, converted with the same call the code
# under test uses so that the expectations do not depend on the
# timezone the tests run in.
WHEN = 1700000000
WHEN_LOCAL = str(datetime.datetime.fromtimestamp(WHEN))

SOURCE = {
    'name': 'ovirt-prod',
    'type': 'ovirt',
    'last_seen': WHEN,
    'seen_by': 'node1',
    'errored': False,
    'flavor': 'spice;vnc',
    'project_domain_id': 'default',
    'project_name': 'vdi',
    'url': 'https://ovirt.example.com',
    'user_domain_id': 'default',
    'username': 'admin',
    'ca_cert': None,
}

CONSOLE = {
    'uuid': 'c0ffee',
    'name': 'desktop-1',
    'source': 'ovirt-prod',
    'discovered': WHEN,
    'host_subject': 'CN=hv1.example.com',
    'hypervisor': 'hv1',
    'hypervisor_ip': '10.0.0.5',
    'insecure_port': 5900,
    'secure_port': 5901,
    'token_count': 2,
    'sessions': ['sess1'],
}

AUDIT = {
    'total': 17,
    'audit': [
        {'timestamp': WHEN, 'node': 'node1', 'pid': 42, 'session_id': 'sess1',
         'channel': 'main', 'message': 'connected'},
    ],
}

CHANNEL = {
    'channel_type': 'main',
    'client_ip': '10.1.1.1',
    'client_port': 54321,
    'created': WHEN,
    'node': 'node1',
    'pid': 42,
    'session_id': 'sess1',
}

SESSIONS = {
    'sess1': {
        'source': 'ovirt-prod',
        'name': 'desktop-1',
        'uuid': 'c0ffee',
        'channels': [CHANNEL],
    },
}

VV = '[virt-viewer]\ntype=spice\nhost=10.0.0.5\n'


class ErrorTextTestCase(base.MainStateTestCase):
    def test_json_with_an_error_key(self):
        self.assertEqual(
            'that did not work',
            main.error_text(json.dumps({'error': 'that did not work'})))

    def test_json_without_an_error_key(self):
        # Nothing to pull out, so the caller gets the whole body rather
        # than an empty message.
        body = json.dumps({'detail': 'something else'})
        self.assertEqual(body, main.error_text(body))

    def test_text_that_is_not_json(self):
        self.assertEqual(
            '<html>502 Bad Gateway</html>',
            main.error_text('<html>502 Bad Gateway</html>'))

    def test_empty_text(self):
        self.assertEqual('', main.error_text(''))

    def test_control_characters_are_replaced(self):
        self.assertEqual(
            '?[31mred', main.error_text('\x1b[31mred'))
        self.assertEqual(
            '?[31mred', main.error_text(json.dumps({'error': '\x1b[31mred'})))

    def test_long_text_is_truncated(self):
        out = main.error_text('x' * (main.MAX_ERROR_CHARS + 500))
        self.assertEqual(main.MAX_ERROR_CHARS + 3, len(out))
        self.assertTrue(out.endswith('...'))

    def test_none(self):
        # json.loads(None) raises, which the bare except swallows.
        self.assertIsNone(main.error_text(None))


class GroupCatchExceptionsTestCase(base.MainStateTestCase):
    """The CLI group turns an API exception into a message and exit 1."""

    def _run(self, exception):
        @click.group(cls=main.GroupCatchExceptions)
        def group():
            pass

        @group.command(name='boom')
        def boom():
            raise exception

        logger = mock.Mock()
        with mock.patch.object(main, 'LOG', logger):
            e = self.assertRaises(SystemExit, group, ['boom'])

        messages = [call[0][0] % call[0][1:] if len(call[0]) > 1 else call[0][0]
                    for call in logger.error.call_args_list]
        return e.code, messages

    def test_malformed_request(self):
        code, messages = self._run(apiclient.RequestMalformedException(
            'API request failed', 'GET', '/source', 400,
            json.dumps({'error': 'bad name'})))
        self.assertEqual(1, code)
        self.assertEqual(['Malformed Request: bad name'], messages)

    def test_unauthenticated(self):
        # The whole message, as every other status handler asserts.
        # Checking only the prefix is what let this handler print the
        # exception's argument tuple for as long as it did: the prefix
        # was right and everything after it was a repr.
        code, messages = self._run(apiclient.UnauthenticatedException(
            'API unauthenticated', 'POST', '/auth', 401,
            json.dumps({'error': 'invalid credentials'})))
        self.assertEqual(1, code)
        self.assertEqual(['Not authenticated: invalid credentials'], messages)

    def test_unauthenticated_with_a_body_that_is_not_ours(self):
        # error_text() hands back whatever it could not read as a JSON
        # object with an 'error' key, which is what the three handlers
        # beside this one do with a proxy's answer.
        code, messages = self._run(apiclient.UnauthenticatedException(
            'API unauthenticated', 'POST', '/auth', 401, 'denied'))
        self.assertEqual(1, code)
        self.assertEqual(['Not authenticated: denied'], messages)

    def test_unauthorized(self):
        code, messages = self._run(apiclient.UnauthorizedException(
            'API request failed', 'GET', '/source', 403,
            json.dumps({'error': 'not yours'})))
        self.assertEqual(1, code)
        self.assertEqual(['Not authorized: not yours'], messages)

    def test_resource_not_found(self):
        code, messages = self._run(apiclient.ResourceNotFoundException(
            'API request failed', 'GET', '/source/nope', 404,
            json.dumps({'error': 'no such source'})))
        self.assertEqual(1, code)
        self.assertEqual(['Resource not found: no such source'], messages)

    def test_internal_server_error(self):
        # Deliberately the whole body rather than the 'error' field: the
        # server should not have failed, so the detail is wanted.
        code, messages = self._run(apiclient.InternalServerError(
            'API request failed', 'GET', '/source', 500, 'Traceback...'))
        self.assertEqual(1, code)
        self.assertEqual(['Internal Server Error: Traceback...'], messages)

    def test_whole_body_handlers_replace_control_characters(self):
        for exc in (apiclient.InternalServerError, apiclient.APIException):
            code, messages = self._run(exc(
                'API request failed', 'GET', '/source', 502, '\x1b[31mred'))
            self.assertEqual(1, code)
            self.assertNotIn('\x1b', messages[0])
            self.assertIn('?[31mred', messages[0])

    def test_an_unmapped_api_error(self):
        # A 502 or 503 from a proxy in front of the API. The body is
        # printed whole rather than through error_text(), because an
        # unmapped status is one we did not expect and a proxy's error
        # page has no 'error' key to extract.
        code, messages = self._run(apiclient.APIException(
            'API request failed', 'GET', '/source', 503,
            json.dumps({'error': 'unavailable'})))
        self.assertEqual(1, code)
        self.assertEqual(
            ['API error 503: {"error": "unavailable"}'], messages)

    def test_unconfigured(self):
        code, messages = self._run(
            apiclient.UnconfiguredException('no server'))
        self.assertEqual(1, code)
        self.assertEqual(['Not configured: no server'], messages)

    def test_unreachable(self):
        # status_code is None on this one, so it must not reach the bare
        # APIException handler and render as "API error None".
        code, messages = self._run(apiclient.APIUnreachableException(
            'API unreachable', 'GET', 'http://kerbside/api', None,
            'Connection refused'))
        self.assertEqual(1, code)
        self.assertEqual(
            ['Cannot reach the API at http://kerbside/api: Connection refused'],
            messages)

    def test_invalid_response(self):
        code, messages = self._run(apiclient.InvalidException(
            'http://kerbside/api did not return JSON: <html>'))
        self.assertEqual(1, code)
        self.assertEqual(
            ['Invalid response: http://kerbside/api did not return JSON: <html>'],
            messages)

    def test_a_programming_error_still_raises(self):
        # The boundary this class draws is "the server or the invocation
        # was wrong", not "something went wrong". A NameError in a
        # command is a defect in this client and has to keep printing a
        # traceback -- issue #17 was exactly that, and a blanket
        # "except Exception" here would have hidden it behind a message
        # about the server.
        @click.group(cls=main.GroupCatchExceptions)
        def group():
            pass

        @group.command(name='boom')
        def boom():
            raise NameError("name 'output' is not defined")

        self.assertRaises(NameError, group, ['boom'])

    def test_every_exception_class_in_apiclient_is_caught(self):
        # Every exception class apiclient defines, not just the
        # APIException half: InvalidException is a plain Exception and
        # so is whichever one is added next, so a walk over only the
        # APIException subclasses would not have noticed it. A class
        # defined without a handler fails here rather than reaching a
        # user as a traceback the first time something raises it --
        # IncapableException was in exactly that state.
        #
        # Filtered on __module__ so that an exception class imported
        # into apiclient one day is not claimed as ours to handle.
        classes = [
            value for value in vars(apiclient).values()
            if isinstance(value, type)
            and issubclass(value, Exception)
            and value.__module__ == apiclient.__name__]

        # The walk is only as good as what it finds, so assert the two
        # shapes are both in it: a mistake in the filter above would
        # otherwise leave this test passing over an empty list.
        self.assertIn(apiclient.APIException, classes)
        self.assertIn(apiclient.InvalidException, classes)

        for cls in classes:
            if issubclass(cls, apiclient.APIException):
                instance = cls(
                    'API request failed', 'GET', '/source', 503, 'body')
            else:
                instance = cls('something the server did')

            code, messages = self._run(instance)
            self.assertEqual(1, code, '%s was not caught' % cls.__name__)
            self.assertEqual(1, len(messages),
                             '%s logged %d messages' % (cls.__name__,
                                                        len(messages)))

            # ...and the message is for a person: a handler must report
            # the server's reason, not the exception (#57 printed the
            # method and URL). APIException.__init__ now passes its
            # message to Exception, so this holds either way.
            if issubclass(cls, apiclient.APIException):
                self.assertNotIn(
                    str(instance), messages[0],
                    '%s printed the exception argument tuple'
                    % cls.__name__)

    def test_incapable(self):
        code, messages = self._run(
            apiclient.IncapableException('sessions'))
        self.assertEqual(1, code)
        self.assertEqual(['Server is not capable: sessions'], messages)


class CommandTestCase(base.MainStateTestCase):
    """Base class for tests which invoke a single command.

    The commands are invoked directly rather than through the cli
    group, because the group callback adds only the global options and
    obj= supplies those. Each command reads the output format off the
    click context and its client via main._client(), which returns the
    one already cached there -- so a fake client in obj= is all that is
    needed, and is what keeps these tests off the network.
    """

    def setUp(self):
        super().setUp()
        self.client = mock.Mock()

    def invoke(self, command, args=None, output='pretty'):
        result = CliRunner().invoke(
            command, args or [],
            obj={'OUTPUT': output, 'CLIENT': self.client, 'VERBOSE': False})
        return result

    def run_ok(self, command, args=None, output='pretty'):
        result = self.invoke(command, args, output)
        if result.exception:
            raise result.exception
        self.assertEqual(0, result.exit_code)
        return result.output


class SourceCommandTestCase(CommandTestCase):
    def setUp(self):
        super().setUp()
        self.client.get_sources.return_value = [SOURCE]
        self.client.get_source.return_value = SOURCE

    def test_list_json(self):
        output = self.run_ok(main.list_sources, output='json')
        self.assertEqual([SOURCE], json.loads(output))

    def test_list_simple(self):
        output = self.run_ok(main.list_sources, output='simple')
        lines = output.strip().split('\n')
        self.assertEqual('name,type,last seen,seen by,errored', lines[0])
        self.assertEqual(
            'ovirt-prod,ovirt,%s,node1,False' % WHEN_LOCAL, lines[1])

    def test_list_pretty(self):
        output = self.run_ok(main.list_sources)
        self.assertIn('ovirt-prod', output)
        self.assertIn('last seen', output)
        # A table, not the raw epoch.
        self.assertIn('|', output)
        self.assertNotIn(str(WHEN), output)

    def test_show_json(self):
        output = self.run_ok(main.show_source, ['ovirt-prod'], output='json')
        self.assertEqual(SOURCE, json.loads(output))
        self.client.get_source.assert_called_once_with('ovirt-prod')

    def test_show_pretty(self):
        output = self.run_ok(main.show_source, ['ovirt-prod'])
        self.assertIn('Name                : ovirt-prod', output)
        self.assertIn('Last seen           : %s' % WHEN_LOCAL, output)
        # The semicolon separated flavor list is re-joined for humans.
        self.assertIn('Flavors             : spice, vnc', output)

    def test_show_simple(self):
        output = self.run_ok(main.show_source, ['ovirt-prod'], output='simple')
        self.assertIn('Name:ovirt-prod', output)
        self.assertIn('Flavors:spice, vnc', output)

    def test_show_omits_falsy_fields(self):
        # errored is False here, and the show loop skips anything falsy,
        # so a working source does not print "Errored: False".
        output = self.run_ok(main.show_source, ['ovirt-prod'])
        self.assertNotIn('Errored', output)

    def test_show_without_a_ca_certificate(self):
        output = self.run_ok(main.show_source, ['ovirt-prod'])
        self.assertIn('CA Certificate      : none', output)

    def test_show_with_a_ca_certificate(self):
        source = dict(SOURCE)
        source['ca_cert'] = '-----BEGIN CERTIFICATE-----\nMIIB\n'
        self.client.get_source.return_value = source

        output = self.run_ok(main.show_source, ['ovirt-prod'])
        self.assertIn('CA certificate:', output)
        self.assertIn('     -----BEGIN CERTIFICATE-----', output)


class ConsoleCommandTestCase(CommandTestCase):
    def setUp(self):
        super().setUp()
        self.client.get_consoles.return_value = [CONSOLE]
        self.client.get_console.return_value = CONSOLE
        self.client.get_console_audit.return_value = AUDIT

    def test_list_json(self):
        output = self.run_ok(main.list_consoles, output='json')
        self.assertEqual([CONSOLE], json.loads(output))

    def test_list_simple(self):
        output = self.run_ok(main.list_consoles, output='simple')
        lines = output.strip().split('\n')
        self.assertEqual(
            'uuid,name,source,discovered,token count,sessions', lines[0])
        self.assertEqual(
            'c0ffee,desktop-1,ovirt-prod,%s,2,sess1' % WHEN_LOCAL, lines[1])

    def test_list_simple_joins_sessions_with_semicolons(self):
        console = dict(CONSOLE)
        console['sessions'] = ['sess1', 'sess2']
        self.client.get_consoles.return_value = [console]

        output = self.run_ok(main.list_consoles, output='simple')
        # Semicolons, because the fields themselves are comma separated.
        self.assertIn('sess1;sess2', output.strip().split('\n')[1])

    def test_list_pretty(self):
        output = self.run_ok(main.list_consoles)
        self.assertIn('desktop-1', output)
        self.assertIn(WHEN_LOCAL, output)

    def test_show_json(self):
        output = self.run_ok(
            main.show_console, ['ovirt-prod', 'c0ffee'], output='json')
        self.assertEqual(CONSOLE, json.loads(output))
        self.client.get_console.assert_called_once_with('ovirt-prod', 'c0ffee')

    def test_show_pretty(self):
        output = self.run_ok(main.show_console, ['ovirt-prod', 'c0ffee'])
        self.assertIn('Name                : desktop-1', output)
        self.assertIn('UUID                : c0ffee', output)
        self.assertIn('Discovered          : %s' % WHEN_LOCAL, output)
        self.assertIn('Secure VDI port     : 5901', output)

    def test_show_simple(self):
        output = self.run_ok(
            main.show_console, ['ovirt-prod', 'c0ffee'], output='simple')
        self.assertIn('Name:desktop-1', output)
        self.assertIn('UUID:c0ffee', output)

    def test_show_with_sessions(self):
        output = self.run_ok(main.show_console, ['ovirt-prod', 'c0ffee'])
        self.assertIn('Sessions:', output)
        self.assertIn('     sess1', output)

    def test_show_without_sessions(self):
        console = dict(CONSOLE)
        console['sessions'] = []
        self.client.get_console.return_value = console

        output = self.run_ok(main.show_console, ['ovirt-prod', 'c0ffee'])
        self.assertIn('Sessions            : none', output)

    def test_audit_json(self):
        output = self.run_ok(
            main.audit_console, ['ovirt-prod', 'c0ffee'], output='json')
        self.assertEqual(AUDIT, json.loads(output))

    def test_audit_default_limit(self):
        self.run_ok(main.audit_console, ['ovirt-prod', 'c0ffee'], output='json')
        self.client.get_console_audit.assert_called_once_with(
            'ovirt-prod', 'c0ffee', 200)

    def test_audit_explicit_limit(self):
        self.run_ok(
            main.audit_console, ['ovirt-prod', 'c0ffee', '--limit', '5'],
            output='json')
        self.client.get_console_audit.assert_called_once_with(
            'ovirt-prod', 'c0ffee', 5)

    def test_audit_simple(self):
        output = self.run_ok(
            main.audit_console, ['ovirt-prod', 'c0ffee'], output='simple')
        # The count header is printed for every non-JSON format, so that
        # a truncated listing says so.
        self.assertIn('There are 17 audit events, displaying 1', output)
        self.assertIn('timestamp,node,pid,session_id,channel,message', output)
        # The simple format prints the raw epoch rather than a datetime.
        self.assertIn('%s,node1,42,sess1,main,connected' % WHEN, output)

    def test_audit_pretty(self):
        output = self.run_ok(main.audit_console, ['ovirt-prod', 'c0ffee'])
        self.assertIn('There are 17 audit events, displaying 1', output)
        self.assertIn(WHEN_LOCAL, output)
        self.assertIn('connected', output)

    def test_terminate(self):
        self.run_ok(main.terminate_console, ['ovirt-prod', 'c0ffee'])
        self.client.console_terminate.assert_called_once_with(
            'ovirt-prod', 'c0ffee')


class VvCommandTestCase(CommandTestCase):
    def setUp(self):
        super().setUp()
        self.client.get_console_direct_vv.return_value = VV
        self.client.get_console_proxy_vv.return_value = VV

        patcher = mock.patch.object(main.subprocess, 'run')
        self.subprocess_run = patcher.start()
        self.addCleanup(patcher.stop)
        self.subprocess_run.return_value = mock.Mock(returncode=0)

    def _output_path(self, name='console.vv'):
        # The directory goes too, not just the file in it: these tests
        # run repeatedly on long lived CI runners, and a per test empty
        # directory left in TMPDIR accumulates.
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        return os.path.join(directory, name)

    def _launched_path(self):
        """The path the viewer was launched against.

        Parsed with shlex rather than str.split() because the helper
        quotes the path, which is the point of
        test_an_output_path_with_a_space_is_quoted.
        """
        command = self.subprocess_run.call_args[0][0]
        return shlex.split(command)[-1]

    def test_direct_uses_the_direct_endpoint(self):
        self.run_ok(
            main.direct_console,
            ['ovirt-prod', 'c0ffee', '--execute', 'none'])
        self.client.get_console_direct_vv.assert_called_once_with(
            'ovirt-prod', 'c0ffee')
        self.assertFalse(self.client.get_console_proxy_vv.called)

    def test_proxy_uses_the_proxy_endpoint(self):
        self.run_ok(
            main.proxy_console,
            ['ovirt-prod', 'c0ffee', '--execute', 'none'])
        self.client.get_console_proxy_vv.assert_called_once_with(
            'ovirt-prod', 'c0ffee')
        self.assertFalse(self.client.get_console_direct_vv.called)

    def test_execute_none_launches_nothing(self):
        self.run_ok(
            main.direct_console,
            ['ovirt-prod', 'c0ffee', '--execute', 'none'])
        self.assertFalse(self.subprocess_run.called)

    def test_output_writes_the_vv_file(self):
        path = self._output_path()
        self.run_ok(
            main.direct_console,
            ['ovirt-prod', 'c0ffee', '--execute', 'none', '--output', path])
        with open(path) as f:
            self.assertEqual(VV, f.read())

    def test_the_viewer_is_launched_against_the_temporary_file(self):
        self.run_ok(main.direct_console, ['ovirt-prod', 'c0ffee'])
        self.assertEqual(1, self.subprocess_run.call_count)

        command = self.subprocess_run.call_args[0][0]
        self.assertTrue(command.startswith('remote-viewer '))
        self.assertTrue(self.subprocess_run.call_args[1]['shell'])

    def test_the_temporary_file_is_removed_afterwards(self):
        written = {}

        def record(command, shell=False):
            path = shlex.split(command)[-1]
            with open(path) as f:
                written['path'] = path
                written['content'] = f.read()
            return mock.Mock(returncode=0)

        self.subprocess_run.side_effect = record
        self.run_ok(main.direct_console, ['ovirt-prod', 'c0ffee'])

        # The viewer saw the file...
        self.assertEqual(VV, written['content'])
        # ...and it is gone now, because it held a console token.
        self.assertFalse(os.path.exists(written['path']))

    def test_the_temporary_file_is_removed_when_the_viewer_fails(self):
        written = {}

        def fail(command, shell=False):
            written['path'] = shlex.split(command)[-1]
            raise OSError('no remote-viewer here')

        self.subprocess_run.side_effect = fail
        result = self.invoke(main.direct_console, ['ovirt-prod', 'c0ffee'])
        self.assertIsInstance(result.exception, OSError)

        # Nothing left in TMPDIR holding a token. The helper's finally
        # clause is what guarantees this, so the path the viewer was
        # handed is what has to be checked -- that it was handed one at
        # all is the KeyError this would raise otherwise.
        self.assertFalse(os.path.exists(written['path']))

    def test_the_viewer_is_launched_against_the_output_file(self):
        # https://github.com/shakenfist/kerbside-client/issues/17: this
        # used to raise NameError, because the --output branch ran the
        # viewer against the temporary file's name, which only the
        # other branch bound.
        path = self._output_path()
        self.run_ok(
            main.direct_console, ['ovirt-prod', 'c0ffee', '--output', path])

        self.subprocess_run.assert_called_once_with(
            'remote-viewer %s' % path, shell=True)
        self.assertEqual(path, self._launched_path())

    def test_an_output_path_with_a_space_is_quoted(self):
        # The command goes to a shell, so a path that needs quoting has
        # to get it. Unquoted, this launched the viewer against two
        # arguments; the same hole ran a ';' or '$(...)' in the path.
        path = self._output_path('my console.vv')
        self.run_ok(
            main.direct_console, ['ovirt-prod', 'c0ffee', '--output', path])

        command = self.subprocess_run.call_args[0][0]
        self.assertEqual(['remote-viewer', path], shlex.split(command))
        self.assertNotIn(' %s' % path, command)

    def test_an_output_path_with_shell_metacharacters_is_quoted(self):
        path = self._output_path('console;touch pwned.vv')
        self.run_ok(
            main.direct_console, ['ovirt-prod', 'c0ffee', '--output', path])

        command = self.subprocess_run.call_args[0][0]
        self.assertEqual(['remote-viewer', path], shlex.split(command))
        # One command, not two: the ';' is inside the quoting.
        self.assertEqual(path, self._launched_path())

    def test_the_output_file_is_not_world_readable(self):
        # It holds a single use console token, so it must not be
        # created at the process umask. mkstemp() gives the temporary
        # path 0600; a caller named path is opened by the helper.
        path = self._output_path()
        self.run_ok(
            main.direct_console,
            ['ovirt-prod', 'c0ffee', '--execute', 'none', '--output', path])

        mode = stat.S_IMODE(os.stat(path).st_mode)
        self.assertEqual(0o600, mode, 'mode is %o' % mode)

    def test_an_existing_output_file_is_tightened(self):
        # O_CREAT's mode argument is ignored for a file that already
        # exists, so a pre-existing world readable destination would
        # keep its mode and hold a token in it.
        path = self._output_path()
        with open(path, 'w') as f:
            f.write('stale')
        os.chmod(path, 0o644)

        self.run_ok(
            main.direct_console,
            ['ovirt-prod', 'c0ffee', '--execute', 'none', '--output', path])

        mode = stat.S_IMODE(os.stat(path).st_mode)
        self.assertEqual(0o600, mode, 'mode is %o' % mode)
        with open(path) as f:
            self.assertEqual(VV, f.read())

    def test_output_can_be_a_device(self):
        # --output does not have to name a regular file: "-o /dev/stdout
        # --execute none" is a reasonable way to ask for the contents.
        # Tightening the mode has to skip those -- /dev/null is root
        # owned, so chmod on it is EPERM even for its writer.
        self.run_ok(
            main.direct_console,
            ['ovirt-prod', 'c0ffee', '--execute', 'none',
             '--output', '/dev/null'])

    def test_the_temporary_file_is_not_world_readable(self):
        written = {}

        def record(command, shell=False):
            path = shlex.split(command)[-1]
            written['mode'] = stat.S_IMODE(os.stat(path).st_mode)
            return mock.Mock(returncode=0)

        self.subprocess_run.side_effect = record
        self.run_ok(main.direct_console, ['ovirt-prod', 'c0ffee'])
        self.assertEqual(0o600, written['mode'], 'mode is %o' % written['mode'])

    def test_the_output_file_is_kept_afterwards(self):
        # Unlike the temporary file: a path the caller named is theirs,
        # which is the whole point of asking for one.
        path = self._output_path()
        self.run_ok(
            main.direct_console, ['ovirt-prod', 'c0ffee', '--output', path])

        self.assertTrue(os.path.exists(path))
        with open(path) as f:
            self.assertEqual(VV, f.read())

    def test_the_output_file_is_kept_when_the_viewer_fails(self):
        # The helper's finally clause removes the temporary file on the
        # way out; it must not reach a file the caller named.
        self.subprocess_run.side_effect = OSError('no remote-viewer here')
        path = self._output_path()

        result = self.invoke(
            main.direct_console, ['ovirt-prod', 'c0ffee', '--output', path])
        self.assertIsInstance(result.exception, OSError)
        self.assertTrue(os.path.exists(path))


class SessionCommandTestCase(CommandTestCase):
    def setUp(self):
        super().setUp()
        self.client.get_sessions.return_value = SESSIONS

    def test_list_json(self):
        output = self.run_ok(main.list_sessions, output='json')
        self.assertEqual(SESSIONS, json.loads(output))

    def test_list_simple(self):
        output = self.run_ok(main.list_sessions, output='simple')
        lines = output.strip().split('\n')
        self.assertEqual(
            'source,name,console uuid,session id,created,client ip', lines[0])
        # The simple format reports the raw epoch, where the pretty one
        # below formats it.
        self.assertIn('ovirt-prod,desktop-1,c0ffee,sess1,%s,10.1.1.1' % WHEN,
                      lines[1])

    def test_list_pretty(self):
        output = self.run_ok(main.list_sessions)
        self.assertIn('ovirt-prod', output)
        self.assertIn('desktop-1', output)
        self.assertIn('10.1.1.1', output)
        self.assertIn(WHEN_LOCAL, output)

    def test_list_reports_the_earliest_channel_creation(self):
        # A session has a channel per SPICE channel type, each created
        # at a slightly different moment; the listing shows when the
        # session started, which is the earliest of them. Here the
        # earliest is last in the list, where the test below puts it
        # first: a fix that only worked for one of those orderings
        # would pass one of these two and fail the other.
        early = dict(CHANNEL, created=WHEN - 60, channel_type='display')
        self.client.get_sessions.return_value = {
            'sess1': dict(SESSIONS['sess1'], channels=[CHANNEL, early])}

        output = self.run_ok(main.list_sessions)
        self.assertIn(str(datetime.datetime.fromtimestamp(WHEN - 60)), output)

    def test_list_reports_the_earliest_channel_throughout(self):
        # https://github.com/shakenfist/kerbside-client/issues/31: the
        # timestamp was minimised across the channels while the session
        # id and client address came from whichever channel the loop
        # had left bound -- the last one -- so a session whose channels
        # came from different addresses reported a mix of two. All
        # three columns describe one channel, the earliest.
        early = dict(CHANNEL, created=WHEN - 60, channel_type='display',
                     client_ip='10.2.2.2', session_id='sess1-display')
        self.client.get_sessions.return_value = {
            'sess1': dict(SESSIONS['sess1'], channels=[early, CHANNEL])}

        output = self.run_ok(main.list_sessions)
        self.assertIn(str(datetime.datetime.fromtimestamp(WHEN - 60)), output)
        self.assertIn('10.2.2.2', output)
        self.assertIn('sess1-display', output)
        # ...and nothing from the later channel, which is what used to
        # fill these two columns.
        self.assertNotIn('10.1.1.1', output)
        self.assertNotIn(WHEN_LOCAL, output)

    def test_list_breaks_a_tie_by_list_order(self):
        # Two channels created in the same second is the one case where
        # "the earliest" does not name a single channel. min() keeps the
        # first, which is the order the server sent, and the row is
        # consistent either way -- all three columns come from the one
        # channel. Pinned because a later change to the key or to the
        # comparison could silently take the columns from different
        # channels again, which is #31.
        tied = dict(CHANNEL, channel_type='display', client_ip='10.2.2.2',
                    session_id='sess1-display')
        self.assertEqual(CHANNEL['created'], tied['created'])
        self.client.get_sessions.return_value = {
            'sess1': dict(SESSIONS['sess1'], channels=[CHANNEL, tied])}

        output = self.run_ok(main.list_sessions)
        self.assertIn('10.1.1.1', output)
        self.assertNotIn('10.2.2.2', output)
        self.assertNotIn('sess1-display', output)

    def test_list_with_no_channels(self):
        # Also #31: an empty channels list never bound the loop
        # variable, so reading it after the loop raised
        # UnboundLocalError -- and one such session took the whole
        # listing down, not just its own row. The window is small but
        # real: a session torn down between the server building the
        # list and the client printing it.
        self.client.get_sessions.return_value = {
            'sess1': dict(SESSIONS['sess1'], channels=[])}

        output = self.run_ok(main.list_sessions)
        # The session is still listed, with what is known about it.
        self.assertIn('ovirt-prod', output)
        self.assertIn('desktop-1', output)
        self.assertIn('c0ffee', output)

    def test_list_with_no_channels_does_not_hide_the_others(self):
        self.client.get_sessions.return_value = {
            'sess1': dict(SESSIONS['sess1'], channels=[]),
            'sess2': dict(SESSIONS['sess1'], name='desktop-2'),
        }

        output = self.run_ok(main.list_sessions)
        self.assertIn('desktop-1', output)
        self.assertIn('desktop-2', output)
        self.assertIn('10.1.1.1', output)

    def test_list_with_no_console(self):
        # #58: the server builds a session from the console token which
        # minted it and then attaches the channels, so a session whose
        # token has gone while its channels have not arrives as a
        # channels list and nothing else. Indexing source, name and
        # uuid took the whole listing down on one such session, which
        # is the same fault as the empty channels list above, one level
        # up in the dict that holds that list.
        self.client.get_sessions.return_value = {
            'sess1': {'channels': [CHANNEL]}}

        output = self.run_ok(main.list_sessions)
        # The row is still printed, from the channel, which is what an
        # operator looking at this listing is usually after.
        self.assertIn('10.1.1.1', output)
        self.assertIn('sess1', output)
        self.assertIn(WHEN_LOCAL, output)

    def test_list_with_no_console_does_not_hide_the_others(self):
        self.client.get_sessions.return_value = {
            'sess1': {'channels': [CHANNEL]},
            'sess2': dict(SESSIONS['sess1'], name='desktop-2'),
        }

        output = self.run_ok(main.list_sessions)
        self.assertIn('desktop-2', output)
        self.assertIn('ovirt-prod', output)

    def test_list_with_no_console_simple(self):
        # The simple branch had the identical shape and the identical
        # bug, as it did for #31.
        self.client.get_sessions.return_value = {
            'sess1': {'channels': [CHANNEL]}}

        output = self.run_ok(main.list_sessions, output='simple')
        lines = output.strip().split('\n')
        self.assertEqual(
            '%s,%s,%s,sess1,%s,10.1.1.1'
            % (main.UNKNOWN, main.UNKNOWN, main.UNKNOWN, WHEN),
            lines[1])

    def test_list_with_neither_console_nor_channels(self):
        # Both halves of a row unknown at once. Nothing says the two
        # windows cannot overlap, and each guard is written as though
        # the other is not there.
        self.client.get_sessions.return_value = {'sess1': {'channels': []}}

        output = self.run_ok(main.list_sessions, output='simple')
        lines = output.strip().split('\n')
        # The session id is the dict key, so it survives both halves.
        self.assertEqual(','.join([main.UNKNOWN] * 3 + ['sess1']
                                  + [main.UNKNOWN] * 2), lines[1])

    def test_list_with_null_console_fields(self):
        self.client.get_sessions.return_value = {
            'sess1': {'source': None, 'name': '', 'uuid': 'c0ffee'}}
        output = self.run_ok(main.list_sessions, output='simple')
        # Falsy-but-present console fields, and no 'channels' key at all.
        self.assertEqual(
            '%s,%s,c0ffee,sess1,%s,%s'
            % (main.UNKNOWN, main.UNKNOWN, main.UNKNOWN, main.UNKNOWN),
            output.strip().split('\n')[1])

    def test_list_with_no_channels_simple(self):
        # The simple branch had the identical shape and the identical
        # bug, and it also seeded the minimum with time.time() where
        # the pretty branch used datetime.now(), so the two formats
        # disagreed about what an unconstrained timestamp even was.
        # Neither seeds anything now.
        self.client.get_sessions.return_value = {
            'sess1': dict(SESSIONS['sess1'], channels=[])}

        output = self.run_ok(main.list_sessions, output='simple')
        lines = output.strip().split('\n')
        self.assertEqual(
            'ovirt-prod,desktop-1,c0ffee,sess1,%s,%s'
            % (main.UNKNOWN, main.UNKNOWN),
            lines[1])

    def test_show_pretty(self):
        # https://github.com/shakenfist/kerbside-client/issues/30: this
        # used to raise TypeError in every format but json, because
        # show_session iterated the session dict -- whose keys are the
        # four strings source, name, uuid and channels -- rather than
        # its channels list.
        output = self.run_ok(main.show_session, ['sess1'])
        self.assertIn('main', output)
        self.assertIn('10.1.1.1', output)
        self.assertIn('54321', output)
        self.assertIn('node1', output)
        self.assertIn(WHEN_LOCAL, output)

    def test_show_simple(self):
        output = self.run_ok(main.show_session, ['sess1'], output='simple')
        lines = output.strip().split('\n')
        self.assertEqual(
            'channel type,client ip,client port,created,node,pid', lines[0])
        # Raw epoch, as everywhere else in the simple format.
        self.assertEqual('main,10.1.1.1,54321,%s,node1,42' % WHEN, lines[1])

    def test_show_renders_a_row_per_channel(self):
        self.client.get_sessions.return_value = {
            'sess1': dict(
                SESSIONS['sess1'],
                channels=[CHANNEL,
                          dict(CHANNEL, channel_type='display',
                               client_port=54322)])}

        output = self.run_ok(main.show_session, ['sess1'], output='simple')
        lines = output.strip().split('\n')
        self.assertEqual(3, len(lines))
        self.assertIn('main,', lines[1])
        self.assertIn('display,', lines[2])

    def test_show_a_session_with_no_channels(self):
        # The headings and an empty table, not a crash: an empty
        # channels list, or no 'channels' key at all, is a real state
        # the server can report.
        for session in (
                dict(SESSIONS['sess1'], channels=[]),
                {'source': 'ovirt-prod', 'name': 'desktop-1',
                 'uuid': 'c0ffee'}):
            self.client.get_sessions.return_value = {'sess1': session}
            output = self.run_ok(
                main.show_session, ['sess1'], output='simple')
            self.assertEqual(
                'channel type,client ip,client port,created,node,pid',
                output.strip())
            output = self.run_ok(main.show_session, ['sess1'])
            self.assertIn('channel type', output)
            self.assertNotIn('main', output)
            self.assertNotIn('display', output)

    def test_show_json_works(self):
        output = self.run_ok(main.show_session, ['sess1'], output='json')
        self.assertEqual(SESSIONS['sess1'], json.loads(output))

    def test_show_an_unknown_session_in_json(self):
        # json renders the miss as null and leaves the caller to notice.
        # That is the established contract, so it is left alone; the
        # human formats below have nothing to render and say so.
        output = self.run_ok(main.show_session, ['nope'], output='json')
        self.assertIsNone(json.loads(output))

    def test_show_an_unknown_session(self):
        # Also #30: with no entry to read, both human formats reached
        # for channels on None and raised the same TypeError.
        for output_format in ['pretty', 'simple']:
            result = self.invoke(
                main.show_session, ['nope'], output=output_format)
            self.assertEqual(
                1, result.exit_code,
                'wrong exit code for the %s format' % output_format)
            # A deliberate exit, not an exception escaping the command.
            self.assertIsInstance(result.exception, SystemExit)

    def test_terminate(self):
        self.run_ok(main.terminate_session, ['sess1'])
        self.client.session_terminate.assert_called_once_with('sess1')


class VersionCommandTestCase(CommandTestCase, base.ApiClientStateTestCase):
    """Both base classes, because this calls get_user_agent() directly.

    That memoises the package version into apiclient.VERSION_CACHE, so
    this class touches a global of apiclient's as well as main's and
    has to put both back. It was order independent only because
    UserAgentTestCase.setUp happens to reset the cache.
    """

    def test_version_prints_the_user_agent(self):
        output = self.run_ok(main.version)
        self.assertEqual(apiclient.get_user_agent(), output.strip())
        self.assertIn('Kerbside/', output)

    def test_version_needs_no_client(self):
        # The command itself never touches the API...
        self.run_ok(main.version)
        self.assertEqual([], self.client.method_calls)

    def test_version_through_the_cli_group_needs_no_server(self):
        # https://github.com/shakenfist/kerbside-client/issues/18: and
        # neither does reaching it. The group callback used to build a
        # client -- which probes the server -- before click dispatched
        # to any subcommand, so asking the client its own version
        # needed a reachable Kerbside. Nothing is patched out here: a
        # real Client would raise UnconfiguredException with no api
        # url, so this passing means none was built.
        result = CliRunner().invoke(
            main.cli, ['version'], env={'KERBSIDE_API_URL': None})

        if result.exception:
            raise result.exception
        self.assertEqual(0, result.exit_code)
        self.assertIn('Kerbside/', result.output)


class CliGroupTestCase(base.MainStateTestCase):
    """The group callback, and the lazy client it configures.

    apiclient.Client is patched out because constructing a real one
    probes the server for its capabilities. The subcommand used here is
    a stand-in which does nothing but ask for the client, so that what
    is under test is the callback's plumbing and _client() reading it,
    and nothing a real command does with the result.
    """

    def setUp(self):
        super().setUp()
        patcher = mock.patch.object(main.apiclient, 'Client')
        self.client_class = patcher.start()
        self.addCleanup(patcher.stop)

        self.clients = []

        @click.command(name='needs-client')
        @click.pass_context
        def needs_client(ctx):
            self.clients.append(main._client(ctx))

        self.needs_client = needs_client

    def invoke(self, args, env=None, command='needs-client'):
        """Run the group, registering the stand-in as a subcommand.

        Registered on the group rather than invoked directly, so that
        the callback runs and click's own dispatch decides when the
        subcommand body -- and therefore _client() -- is reached.
        """
        env = dict(env or {})
        env.setdefault('KERBSIDE_API_URL', None)
        env.setdefault('KERBSIDE_TOKEN', None)

        with mock.patch.dict(main.cli.commands,
                             {command: self.needs_client}):
            result = CliRunner().invoke(main.cli, args, env=env)

        if result.exception and not isinstance(result.exception, SystemExit):
            raise result.exception
        return result

    def test_apiurl_option(self):
        self.invoke(['--apiurl', 'http://kerbside.example.com/api',
                     'needs-client'])
        self.assertEqual(
            'http://kerbside.example.com/api',
            self.client_class.call_args[1]['base_url'])

    def test_apiurl_comes_from_the_environment(self):
        # KERBSIDE_API_URL is how this is configured in practice; there
        # is no config file.
        self.invoke(
            ['needs-client'],
            env={'KERBSIDE_API_URL': 'http://from-env/api'})
        self.assertEqual(
            'http://from-env/api', self.client_class.call_args[1]['base_url'])

    def test_the_option_beats_the_environment(self):
        self.invoke(
            ['--apiurl', 'http://from-flag/api', 'needs-client'],
            env={'KERBSIDE_API_URL': 'http://from-env/api'})
        self.assertEqual(
            'http://from-flag/api', self.client_class.call_args[1]['base_url'])

    def test_token_option(self):
        self.invoke(['--apiurl', 'http://x/api', '--token', 'from-flag',
                     'needs-client'])
        self.assertEqual('from-flag', self.client_class.call_args[1]['token'])

    def test_token_comes_from_the_environment(self):
        self.invoke(['--apiurl', 'http://x/api', 'needs-client'],
                    env={'KERBSIDE_TOKEN': 'from-env'})
        self.assertEqual('from-env', self.client_class.call_args[1]['token'])

    def test_no_token_means_logging_in(self):
        self.invoke(['--apiurl', 'http://x/api', 'needs-client'])
        self.assertIsNone(self.client_class.call_args[1]['token'])

    def test_the_client_is_given_the_console_logger(self):
        # So that the client's debug logging is formatted like the rest
        # of the CLI's rather than going to logging's own default.
        self.invoke(['--apiurl', 'http://x/api', 'needs-client'])
        self.assertIs(main.LOG, self.client_class.call_args[1]['logger'])

    def test_the_client_is_published_as_a_module_global(self):
        self.invoke(['--apiurl', 'http://x/api', 'needs-client'])
        self.assertIs(self.client_class.return_value, main.CLIENT)

    def test_verbose_turns_on_debug_logging(self):
        self.invoke(['--verbose', '--apiurl', 'http://x/api',
                     'needs-client'])
        self.assertEqual(logging.DEBUG, main.LOG.logger.level)

    def test_not_verbose_is_info(self):
        main.LOG.setLevel(logging.DEBUG)
        self.invoke(['--apiurl', 'http://x/api', 'needs-client'])
        self.assertEqual(logging.INFO, main.LOG.logger.level)

    def test_a_command_which_asks_for_the_client_gets_one(self):
        self.invoke(['--apiurl', 'http://x/api', 'needs-client'])
        self.assertEqual([self.client_class.return_value], self.clients)

    def test_no_client_is_built_for_a_command_that_wants_none(self):
        # The point of #18: "version" is purely local, so running it
        # must not probe a server. Nothing patches the command out
        # here -- it is the real one.
        result = self.invoke(['--apiurl', 'http://x/api', 'version'],
                             command='unused')
        self.assertEqual(0, result.exit_code)
        self.assertFalse(self.client_class.called)

    def test_the_client_is_built_once_and_reused(self):
        # Two asks within one invocation, because the cache lives on
        # the context: a command that needed the client twice would
        # otherwise probe the server twice.
        @click.command(name='twice')
        @click.pass_context
        def twice(ctx):
            self.clients.append(main._client(ctx))
            self.clients.append(main._client(ctx))

        self.needs_client = twice
        self.invoke(['--apiurl', 'http://x/api', 'needs-client'])

        self.assertEqual(1, self.client_class.call_count)
        self.assertEqual(2, len(self.clients))
        self.assertIs(self.clients[0], self.clients[1])

    def test_output_formats_are_mutually_exclusive(self):
        for args, expected in [([], 'pretty'),
                               (['--pretty'], 'pretty'),
                               (['--simple'], 'simple'),
                               (['--json'], 'json'),
                               (['--simple', '--json'], 'json'),
                               (['--json', '--simple'], 'simple')]:
            captured = {}

            @click.command(name='capture')
            @click.pass_context
            def capture(ctx):
                captured.update(ctx.obj)

            with mock.patch.dict(main.cli.commands, {'capture': capture}):
                self.invoke(args + ['--apiurl', 'http://x/api', 'capture'])

            self.assertEqual(
                expected, captured['OUTPUT'],
                'wrong output format for %s' % (args,))


class CommandCoverageTestCase(base.MainStateTestCase):
    def test_every_command_has_tests(self):
        # The output formats are implemented per command rather than
        # centrally, so a new command is a new set of format branches.
        # This fails when one is added without tests alongside it.
        expected = {
            'source': {'list', 'show'},
            'console': {'list', 'show', 'audit', 'direct', 'proxy', 'terminate'},
            'session': {'list', 'show', 'terminate'},
        }
        for group_name, commands in expected.items():
            group = getattr(main, group_name)
            self.assertEqual(
                commands, set(group.commands.keys()),
                'the %s group has gained or lost a command' % group_name)

        self.assertEqual(
            {'source', 'console', 'session', 'version'},
            set(main.cli.commands.keys()))
