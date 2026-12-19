import copy
import json
import logging
import os
import pickle
import sys
import types
from unittest import mock

import requests

import kerbside_client
from kerbside_client import apiclient
from kerbside_client.tests.unit import base


BASE_URL = 'http://kerbside.example.com/api'


class ClientConstructionTestCase(base.ApiClientStateTestCase):
    def test_no_base_url_raises(self):
        self.assertRaises(apiclient.UnconfiguredException, apiclient.Client)

    def test_empty_base_url_raises(self):
        # --apiurl '' and an empty KERBSIDE_API_URL both arrive here as
        # the empty string, not as None.
        self.assertRaises(
            apiclient.UnconfiguredException, apiclient.Client, base_url='')

    def test_capabilities_collected_on_construction(self):
        with mock.patch('kerbside_client.apiclient.requests.request') as r:
            r.return_value = base.FakeResponse(
                body={'capabilities': ['consoles', 'sessions']})
            c = apiclient.Client(base_url=BASE_URL)

        # The probe goes through _actual_request_url, so it carries that
        # method's headers rather than an Accept of its own: the point
        # of routing it there is the status code mapping, and the
        # headers come with it. Authorization is None because nothing
        # has authenticated yet, and requests omits a None valued
        # header, so the request on the wire is unauthenticated.
        self.assertEqual(1, r.call_count)
        self.assertEqual(('GET', BASE_URL), r.call_args[0])
        self.assertTrue(r.call_args[1]['allow_redirects'])
        headers = r.call_args[1]['headers']
        self.assertIsNone(headers['Authorization'])
        self.assertEqual('application/json', headers['Accept'])
        self.assertIn('Kerbside/', headers['User-Agent'])

        self.assertEqual(['consoles', 'sessions'], c.capabilities)
        self.assertEqual({'capabilities': ['consoles', 'sessions']}, c.root_json)
        self.assertIsNone(c.cached_auth)

    def test_a_proxy_error_on_the_probe_raises_an_api_exception(self):
        # The case issue #45 argues from, and the reason the probe was
        # moved onto the request path. A 502 or 503 is a proxy in front
        # of a Kerbside which is not answering, and its body is an HTML
        # error page: before, that page reached json.loads() and raised
        # from there, because the probe never looked at the status code.
        with mock.patch('kerbside_client.apiclient.requests.request') as r:
            r.return_value = base.FakeResponse(
                status_code=503, text='<html><title>503 Service Unavailable</title>')
            e = self.assertRaises(
                apiclient.APIException, apiclient.Client, base_url=BASE_URL)

        self.assertEqual(503, e.status_code)
        self.assertEqual(BASE_URL, e.url)
        # The bare class, because 503 is not in the mapping. Not an
        # InvalidException: the body was never the problem.
        self.assertEqual(apiclient.APIException, type(e))

    def test_a_non_json_probe_body_raises_invalid(self):
        # A 200 which is not JSON: a captive portal or a login page
        # answering every path on the host.
        with mock.patch('kerbside_client.apiclient.requests.request') as r:
            r.return_value = base.FakeResponse(
                status_code=200, text='<html><body>Please log in</body></html>')
            e = self.assertRaises(
                apiclient.InvalidException, apiclient.Client, base_url=BASE_URL)

        self.assertIn(BASE_URL, str(e))
        self.assertIn('Please log in', str(e))

    def test_a_probe_body_which_is_not_an_object_raises_invalid(self):
        # A 200 whose body is valid JSON but not an object: another API
        # answering on this host, or a proxy returning []. It used to be
        # an AttributeError from .get('capabilities') for an array and a
        # traceback either way.
        for body in ([], 42, 'a string', None):
            with mock.patch('kerbside_client.apiclient.requests.request') as r:
                r.return_value = base.FakeResponse(
                    body=body, text=json.dumps(body))
                e = self.assertRaises(
                    apiclient.InvalidException, apiclient.Client,
                    base_url=BASE_URL)

            self.assertIn('did not return a JSON object', str(e),
                          'wrong message for a body of %r' % (body,))
            self.assertIn(BASE_URL, str(e))

    def test_a_404_on_the_probe_fails_construction(self):
        # Pinning the choice rather than softening it. The probe maps
        # status codes now, so a root URL which answers 404 fails in
        # __init__ where it used to leave capabilities empty -- but it
        # never got further than that: _request_url() probes the same
        # URL with redirects disabled before authenticating, and has
        # always raised ResourceNotFoundException from there. All that
        # moved is where the same exception comes from, and the message
        # now names a URL rather than arriving from a later request.
        with mock.patch('kerbside_client.apiclient.requests.request') as r:
            r.return_value = base.FakeResponse(
                status_code=404, body={'error': 'not found'})
            e = self.assertRaises(
                apiclient.ResourceNotFoundException, apiclient.Client,
                base_url=BASE_URL)

        self.assertEqual(404, e.status_code)
        self.assertEqual(BASE_URL, e.url)

    def test_a_401_on_the_probe_fails_construction(self):
        # The other status a root URL without a Kerbside behind it
        # tends to answer. Same reasoning as the 404 above.
        with mock.patch('kerbside_client.apiclient.requests.request') as r:
            r.return_value = base.FakeResponse(
                status_code=401, body={'error': 'denied'})
            e = self.assertRaises(
                apiclient.UnauthenticatedException, apiclient.Client,
                base_url=BASE_URL)

        self.assertEqual(401, e.status_code)

    def test_an_unreachable_server_raises_unreachable(self):
        with mock.patch('kerbside_client.apiclient.requests.request') as r:
            r.side_effect = requests.exceptions.ConnectionError(
                'Connection refused')
            e = self.assertRaises(
                apiclient.APIUnreachableException, apiclient.Client,
                base_url=BASE_URL)

        self.assertEqual(BASE_URL, e.url)
        self.assertIsNone(e.status_code)
        self.assertIn('Connection refused', e.text)

    def test_capabilities_absent_is_empty_list(self):
        # An older server which does not advertise capabilities at all
        # must not break the client, it just has no capabilities.
        c = self._client(body={'version': 1})
        self.assertEqual([], c.capabilities)
        self.assertFalse(c.check_capability('consoles'))

    def test_check_capability(self):
        c = self._client(body={'capabilities': ['consoles']})
        self.assertTrue(c.check_capability('consoles'))
        self.assertFalse(c.check_capability('sessions'))

    def test_verbose_sets_debug_logging(self):
        apiclient.LOG.setLevel(logging.INFO)
        self._client(verbose=True)
        self.assertEqual(logging.DEBUG, apiclient.LOG.level)

    def test_logger_replaces_the_module_logger(self):
        # The CLI hands its console logger in, and the client installs
        # it as the module global rather than keeping it per instance.
        logger = logging.getLogger('test-replacement-logger')
        self._client(logger=logger)
        self.assertIs(logger, apiclient.LOG)

    def _client(self, body=None, **kwargs):
        with mock.patch('kerbside_client.apiclient.requests.request') as r:
            r.return_value = base.FakeResponse(body=body or {'capabilities': []})
            return apiclient.Client(base_url=BASE_URL, **kwargs)


class ClientTestCase(base.ApiClientStateTestCase):
    """Base class for tests against an already constructed client."""

    def setUp(self):
        super().setUp()

        with mock.patch('kerbside_client.apiclient.requests.request') as r:
            r.return_value = base.FakeResponse(body={'capabilities': []})
            self.client = apiclient.Client(base_url=BASE_URL)

        # Pretend we have already authenticated, so that the tests below
        # exercise the request path rather than the login path. The
        # tests which care about authentication clear this.
        self.client.cached_auth = 'Bearer cached-token'

    def request(self, *responses):
        """Patch requests.request to return each response in turn."""
        patcher = mock.patch('kerbside_client.apiclient.requests.request')
        r = patcher.start()
        self.addCleanup(patcher.stop)
        r.side_effect = list(responses)
        return r


class ActualRequestUrlTestCase(ClientTestCase):
    def test_url_is_appended_to_base_url(self):
        r = self.request(base.FakeResponse(body={}))
        self.client._actual_request_url('GET', '/source')
        self.assertEqual(BASE_URL + '/source', r.call_args[0][1])

    def test_headers(self):
        r = self.request(base.FakeResponse(body={}))
        self.client._actual_request_url('GET', '/source')

        headers = r.call_args[1]['headers']
        self.assertEqual('Bearer cached-token', headers['Authorization'])
        self.assertEqual('application/json', headers['Accept'])
        self.assertIn('Kerbside/', headers['User-Agent'])
        # No body, so nothing claims to be sending JSON.
        self.assertNotIn('Content-Type', headers)
        self.assertIsNone(r.call_args[1]['data'])

    def test_data_is_serialised_as_sorted_json(self):
        r = self.request(base.FakeResponse(body={}))
        self.client._actual_request_url('POST', '/source', data={'b': 2, 'a': 1})

        self.assertEqual(
            'application/json', r.call_args[1]['headers']['Content-Type'])
        self.assertEqual(
            {'a': 1, 'b': 2}, json.loads(r.call_args[1]['data']))

    def test_returns_the_response(self):
        response = base.FakeResponse(body={'hello': 'world'})
        self.request(response)
        self.assertIs(
            response, self.client._actual_request_url('GET', '/source'))

    def test_redirects_followed_by_default(self):
        r = self.request(base.FakeResponse(body={}))
        self.client._actual_request_url('GET', '/source')
        self.assertTrue(r.call_args[1]['allow_redirects'])

    def test_non_json_body_is_logged_without_raising(self):
        # The debug logging pretty prints a JSON body and falls back to
        # the raw text for anything else. .vv files take that path.
        apiclient.LOG.setLevel(logging.DEBUG)
        self.request(base.FakeResponse(text='[virt-viewer]\ntype=spice\n'))
        r = self.client._actual_request_url('GET', '/console/a/b/console.vv')
        self.assertIn('virt-viewer', r.text)

    def test_response_history_is_logged(self):
        apiclient.LOG.setLevel(logging.DEBUG)
        hop = base.FakeResponse(
            status_code=301, headers={'Location': BASE_URL + '/v2'})
        hop.url = BASE_URL
        self.request(base.FakeResponse(body={}, history=[hop]))
        self.client._actual_request_url('GET', '/source')


class StatusCodeTestCase(ClientTestCase):
    def test_mapped_status_codes_raise_their_exception(self):
        for status_code, expected in apiclient.STATUS_CODES_TO_ERRORS.items():
            self.request(base.FakeResponse(status_code=status_code, text='boom'))
            e = self.assertRaises(
                expected, self.client._actual_request_url, 'GET', '/source')
            self.assertEqual('API request failed', e.message)
            self.assertEqual('GET', e.method)
            self.assertEqual(BASE_URL + '/source', e.url)
            self.assertEqual(status_code, e.status_code)
            self.assertEqual('boom', e.text)

    def test_the_mapping_covers_the_codes_the_server_returns(self):
        self.assertEqual(
            {400: apiclient.RequestMalformedException,
             401: apiclient.UnauthenticatedException,
             403: apiclient.UnauthorizedException,
             404: apiclient.ResourceNotFoundException,
             500: apiclient.InternalServerError},
            apiclient.STATUS_CODES_TO_ERRORS)

    def test_str_is_the_message_not_the_argument_tuple(self):
        # #57: without super().__init__(message), args keeps all five
        # constructor arguments and str() renders them as a tuple.
        classes = [
            value for value in vars(apiclient).values()
            if isinstance(value, type)
            and issubclass(value, apiclient.APIException)
            and value.__module__ == apiclient.__name__]
        self.assertIn(apiclient.APIUnreachableException, classes)
        for cls in classes:
            e = cls('API request failed', 'GET', '/source', 503, 'body')
            self.assertEqual('API request failed', str(e), cls.__name__)
            self.assertEqual(('API request failed',), e.args, cls.__name__)

    def test_exceptions_survive_pickle_and_copy(self):
        classes = [
            value for value in vars(apiclient).values()
            if isinstance(value, type)
            and issubclass(value, apiclient.APIException)
            and value.__module__ == apiclient.__name__]
        for cls in classes:
            e = cls('API request failed', 'GET', '/source', 503, 'body')
            for clone in (pickle.loads(pickle.dumps(e)), copy.copy(e)):
                self.assertIs(cls, type(clone))
                for attr in ('message', 'method', 'url', 'status_code',
                             'text'):
                    self.assertEqual(
                        getattr(e, attr), getattr(clone, attr),
                        '%s.%s' % (cls.__name__, attr))
                self.assertEqual('API request failed', str(clone))

    def test_every_mapped_exception_is_an_apiexception(self):
        # main.GroupCatchExceptions catches these by name, so each one
        # has to carry the .text attribute APIException defines.
        for expected in apiclient.STATUS_CODES_TO_ERRORS.values():
            self.assertTrue(issubclass(expected, apiclient.APIException))

    def test_unmapped_failure_raises_the_base_exception(self):
        # 502 and 503 are what a proxy in front of the API returns when
        # the API itself is down, and neither is in the mapping.
        self.request(base.FakeResponse(status_code=503, text='unavailable'))
        e = self.assertRaises(
            apiclient.APIException, self.client._actual_request_url, 'GET', '/source')
        self.assertEqual(503, e.status_code)

    def test_200_is_accepted(self):
        self.request(base.FakeResponse(status_code=200, body={}))
        self.client._actual_request_url('GET', '/source')

    def test_301_is_rejected_when_following_redirects(self):
        self.request(base.FakeResponse(status_code=301, text=''))
        self.assertRaises(
            apiclient.APIException, self.client._actual_request_url, 'GET', '')

    def test_301_is_accepted_when_not_following_redirects(self):
        # This is the one caller that wants to see the redirect itself:
        # the probe in _request_url rewrites base_url from it.
        response = base.FakeResponse(
            status_code=301, headers={'Location': 'http://elsewhere/api'})
        self.request(response)
        self.assertIs(
            response,
            self.client._actual_request_url('GET', '', allow_redirects=False))


class TransportFailureTestCase(ClientTestCase):
    """requests raising instead of answering, wherever it is called."""

    def test_a_request_which_never_answers_raises_unreachable(self):
        r = self.request(requests.exceptions.ConnectionError('no route to host'))
        e = self.assertRaises(
            apiclient.APIUnreachableException,
            self.client._actual_request_url, 'GET', '/source')

        self.assertEqual('API unreachable', e.message)
        self.assertEqual('GET', e.method)
        self.assertEqual(BASE_URL + '/source', e.url)
        self.assertIsNone(e.status_code)
        self.assertIn('no route to host', e.text)
        self.assertEqual(1, r.call_count)

    def test_a_timeout_raises_unreachable_too(self):
        # Anything under RequestException, not just a refused
        # connection: a timeout, a DNS failure and a TLS failure all
        # arrive here and none of them is a response.
        self.request(requests.exceptions.Timeout('timed out'))
        self.assertRaises(
            apiclient.APIUnreachableException,
            self.client._actual_request_url, 'GET', '/source')

    def test_the_original_error_is_kept_as_the_cause(self):
        # --verbose has nothing to print without it, and a bug report
        # needs to say which transport failure it was.
        original = requests.exceptions.SSLError('certificate verify failed')
        self.request(original)
        e = self.assertRaises(
            apiclient.APIUnreachableException,
            self.client._actual_request_url, 'GET', '/source')
        self.assertIs(original, e.__cause__)

    def test_authentication_which_never_answers_raises_unreachable(self):
        self.client.cached_auth = None
        self.request(base.FakeResponse(status_code=200, body={}),
                     requests.exceptions.ConnectionError('refused'))
        e = self.assertRaises(
            apiclient.APIUnreachableException,
            self.client._request_url, 'GET', '/source')

        # The auth endpoint, not the one the caller asked for.
        self.assertEqual(BASE_URL + '/auth', e.url)
        self.assertEqual('POST', e.method)

    def test_it_is_an_api_exception(self):
        # An embedder catching APIException catches this as well, which
        # is the whole reason it lives in this module rather than being
        # a requests exception the CLI knows about.
        self.assertTrue(
            issubclass(apiclient.APIUnreachableException, apiclient.APIException))


class AuthenticateTestCase(ClientTestCase):
    def test_credentials_come_from_the_environment(self):
        r = self.request(base.FakeResponse(body={'access_token': 'tok'}))
        with mock.patch.dict(os.environ,
                             {'OS_USERNAME': 'banana', 'OS_PASSWORD': 'sekrit'}):
            auth = self.client._authenticate()

        self.assertEqual('Bearer tok', auth)
        self.assertEqual('POST', r.call_args[0][0])
        self.assertEqual(BASE_URL + '/auth', r.call_args[0][1])
        self.assertEqual(
            {'username': 'banana', 'password': 'sekrit'},
            json.loads(r.call_args[1]['data']))

    def test_authentication_request_is_not_authenticated(self):
        # Nothing to authenticate with yet, so no Authorization header.
        r = self.request(base.FakeResponse(body={'access_token': 'tok'}))
        self.client._authenticate()
        self.assertNotIn('Authorization', r.call_args[1]['headers'])
        self.assertIn('Kerbside/', r.call_args[1]['headers']['User-Agent'])

    def test_missing_credentials_are_sent_as_null(self):
        # Documented rather than endorsed: with OS_USERNAME unset the
        # client posts a null username and lets the server reject it,
        # so the error the user sees comes from the server.
        r = self.request(base.FakeResponse(status_code=401, text='nope'))
        env = {k: v for k, v in os.environ.items()
               if k not in ('OS_USERNAME', 'OS_PASSWORD')}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertRaises(
                apiclient.UnauthenticatedException, self.client._authenticate)
        self.assertEqual(
            {'username': None, 'password': None},
            json.loads(r.call_args[1]['data']))

    def test_failure_raises_unauthenticated(self):
        self.request(base.FakeResponse(status_code=401, text='denied'))
        e = self.assertRaises(
            apiclient.UnauthenticatedException, self.client._authenticate)
        self.assertEqual('API unauthenticated', e.message)
        self.assertEqual('POST', e.method)
        self.assertEqual(BASE_URL + '/auth', e.url)
        self.assertEqual(401, e.status_code)
        self.assertEqual('denied', e.text)

    def test_non_401_failure_also_raises_unauthenticated(self):
        # _authenticate() checks for "not 200" rather than for 401, so a
        # 500 from /auth is reported as an authentication failure too.
        self.request(base.FakeResponse(status_code=500, text='bang'))
        e = self.assertRaises(
            apiclient.UnauthenticatedException, self.client._authenticate)
        self.assertEqual(500, e.status_code)

    def test_a_200_with_no_token_raises_invalid(self):
        # Something which is not Kerbside answering 200 to everything.
        # It used to be a KeyError on 'access_token'.
        self.request(base.FakeResponse(body={'welcome': 'to nginx'}))
        e = self.assertRaises(
            apiclient.InvalidException, self.client._authenticate)
        self.assertIn(BASE_URL + '/auth', str(e))
        self.assertIn('returned no access token', str(e))

    def test_a_200_which_is_not_an_object_raises_invalid(self):
        # A JSON array or scalar from /auth. It used to be a TypeError
        # from the "'access_token' not in body" test, which is a
        # traceback rather than a message.
        for body in ([], 42, 'a string', None):
            self.request(base.FakeResponse(body=body, text=json.dumps(body)))
            e = self.assertRaises(
                apiclient.InvalidException, self.client._authenticate)
            self.assertIn('returned no access token', str(e),
                          'wrong message for a body of %r' % (body,))

    def test_a_200_which_is_not_json_raises_invalid(self):
        self.request(base.FakeResponse(text='<html>login here</html>'))
        e = self.assertRaises(
            apiclient.InvalidException, self.client._authenticate)
        self.assertIn('did not return JSON', str(e))

    def test_no_authentication_failure_quotes_the_body(self):
        # The one request whose contents are deliberately kept out of
        # the debug log, so its failures must not put them on stderr
        # either: a 200 without an access_token can still carry a
        # refresh token or a session identifier.
        for response in (base.FakeResponse(
                             body={'refresh_token': 'sekrit-refresh'}),
                         base.FakeResponse(
                             text='<html>sekrit-refresh</html>')):
            self.request(response)
            e = self.assertRaises(
                apiclient.InvalidException, self.client._authenticate)
            self.assertIn(BASE_URL + '/auth', str(e))
            self.assertNotIn('sekrit-refresh', str(e))


class RequestUrlTestCase(ClientTestCase):
    def setUp(self):
        super().setUp()
        self.client.cached_auth = None

    def test_first_request_probes_authenticates_then_requests(self):
        r = self.request(
            base.FakeResponse(status_code=200, body={}),              # probe
            base.FakeResponse(body={'access_token': 'fresh'}),        # auth
            base.FakeResponse(body={'result': 'ok'}))                 # request

        self.assertEqual({'result': 'ok'}, self.client._request_url('GET', '/x').json())
        self.assertEqual(3, r.call_count)

        # The probe asks the base URL itself, with redirects disabled.
        self.assertEqual(('GET', BASE_URL), r.call_args_list[0][0])
        self.assertFalse(r.call_args_list[0][1]['allow_redirects'])

        # And the real request carries the token the login returned.
        self.assertEqual(
            'Bearer fresh',
            r.call_args_list[2][1]['headers']['Authorization'])

    def test_a_301_probe_rewrites_the_base_url(self):
        moved = 'https://kerbside.example.com/api'
        self.request(
            base.FakeResponse(status_code=301, headers={'Location': moved}),
            base.FakeResponse(body={'access_token': 'fresh'}),
            base.FakeResponse(body={}))

        self.client._request_url('GET', '/x')
        self.assertEqual(moved, self.client.base_url)

    def test_a_200_probe_leaves_the_base_url_alone(self):
        self.request(
            base.FakeResponse(status_code=200, body={}),
            base.FakeResponse(body={'access_token': 'fresh'}),
            base.FakeResponse(body={}))

        self.client._request_url('GET', '/x')
        self.assertEqual(BASE_URL, self.client.base_url)

    def test_an_authenticated_client_does_not_probe(self):
        self.client.cached_auth = 'Bearer cached-token'
        r = self.request(base.FakeResponse(body={}))
        self.client._request_url('GET', '/x')
        self.assertEqual(1, r.call_count)

    def test_a_401_reauthenticates_once_and_retries(self):
        self.client.cached_auth = 'Bearer stale'
        r = self.request(
            base.FakeResponse(status_code=401, text='expired'),   # the request
            base.FakeResponse(body={'access_token': 'fresh'}),    # re-auth
            base.FakeResponse(body={'result': 'ok'}))             # the retry

        self.assertEqual({'result': 'ok'}, self.client._request_url('GET', '/x').json())
        self.assertEqual(
            'Bearer stale', r.call_args_list[0][1]['headers']['Authorization'])
        self.assertEqual(
            'Bearer fresh', r.call_args_list[2][1]['headers']['Authorization'])

    def test_a_second_401_propagates(self):
        # One retry, not a loop: if the freshly minted token is also
        # rejected the caller sees the failure.
        self.client.cached_auth = 'Bearer stale'
        r = self.request(
            base.FakeResponse(status_code=401, text='expired'),
            base.FakeResponse(body={'access_token': 'fresh'}),
            base.FakeResponse(status_code=401, text='still no'))

        self.assertRaises(
            apiclient.UnauthenticatedException,
            self.client._request_url, 'GET', '/x')
        self.assertEqual(3, r.call_count)

    def test_other_errors_are_not_retried(self):
        self.client.cached_auth = 'Bearer cached-token'
        r = self.request(base.FakeResponse(status_code=403, text='nope'))
        self.assertRaises(
            apiclient.UnauthorizedException, self.client._request_url, 'GET', '/x')
        self.assertEqual(1, r.call_count)


class SuppliedTokenTestCase(base.ApiClientStateTestCase):
    """A bearer token handed to the client instead of a login."""

    TOKEN = 'pre-minted-token'

    def setUp(self):
        super().setUp()
        with mock.patch('kerbside_client.apiclient.requests.request') as r:
            r.return_value = base.FakeResponse(body={'capabilities': []})
            self.client = apiclient.Client(base_url=BASE_URL, token=self.TOKEN)

    def request(self, *responses):
        patcher = mock.patch('kerbside_client.apiclient.requests.request')
        r = patcher.start()
        self.addCleanup(patcher.stop)
        r.side_effect = list(responses)
        return r

    def test_the_token_is_sent_without_logging_in(self):
        r = self.request(
            base.FakeResponse(status_code=200, body={}),      # probe
            base.FakeResponse(body={'result': 'ok'}))         # request

        self.assertEqual({'result': 'ok'}, self.client._request_url('GET', '/x').json())
        self.assertEqual(2, r.call_count)
        self.assertNotIn(BASE_URL + '/auth', [c[0][1] for c in r.call_args_list])
        self.assertEqual(
            'Bearer %s' % self.TOKEN,
            r.call_args_list[1][1]['headers']['Authorization'])

    def test_the_token_wins_over_credentials_in_the_environment(self):
        r = self.request(
            base.FakeResponse(status_code=200, body={}),
            base.FakeResponse(body={}))
        with mock.patch.dict(os.environ,
                             {'OS_USERNAME': 'banana', 'OS_PASSWORD': 'sekrit'}):
            self.client._request_url('GET', '/x')

        self.assertNotIn('POST', [c[0][0] for c in r.call_args_list])
        self.assertEqual(
            'Bearer %s' % self.TOKEN,
            r.call_args_list[1][1]['headers']['Authorization'])

    def test_the_redirect_probe_still_runs(self):
        # The probe is independent of how the client authenticates, and
        # the token has to go to the server the redirect names.
        moved = 'https://kerbside.example.com/api'
        r = self.request(
            base.FakeResponse(status_code=301, headers={'Location': moved}),
            base.FakeResponse(body={}))

        self.client._request_url('GET', '/x')
        self.assertEqual(moved, self.client.base_url)
        self.assertEqual(('GET', BASE_URL), r.call_args_list[0][0])
        self.assertEqual(('GET', moved + '/x'), r.call_args_list[1][0])

    def test_a_rejected_token_is_not_replaced_by_a_login(self):
        # The server's reason -- here an expiry -- is what reaches the
        # user, not /auth refusing a null username.
        self.client.cached_auth = 'Bearer %s' % self.TOKEN
        r = self.request(
            base.FakeResponse(status_code=401, text='{"error": "token expired"}'))

        e = self.assertRaises(
            apiclient.UnauthenticatedException,
            self.client._request_url, 'GET', '/x')
        self.assertEqual(1, r.call_count)
        self.assertEqual(BASE_URL + '/x', e.url)
        self.assertEqual('{"error": "token expired"}', e.text)

    def test_an_empty_token_logs_in(self):
        # KERBSIDE_TOKEN='' arrives as the empty string, and means no
        # token rather than an empty bearer.
        with mock.patch('kerbside_client.apiclient.requests.request') as r:
            r.return_value = base.FakeResponse(body={'capabilities': []})
            client = apiclient.Client(base_url=BASE_URL, token='')

        r = self.request(base.FakeResponse(body={'access_token': 'fresh'}))
        self.assertEqual('Bearer fresh', client._authenticate())
        self.assertEqual(('POST', BASE_URL + '/auth'), r.call_args[0])

    def test_the_token_is_not_logged(self):
        logger = logging.getLogger('test-token-not-logged')
        logger.propagate = False
        with mock.patch('kerbside_client.apiclient.requests.request') as r:
            r.return_value = base.FakeResponse(body={'capabilities': []})
            client = apiclient.Client(
                base_url=BASE_URL, token=self.TOKEN, logger=logger, verbose=True)

        self.request(
            base.FakeResponse(status_code=200, body={}),
            base.FakeResponse(body={'result': 'ok'}))
        with self.assertLogs(logger, level='DEBUG') as logs:
            client._request_url('GET', '/x')

        self.assertTrue(logs.output)
        for line in logs.output:
            self.assertNotIn(self.TOKEN, line)


class EndpointTestCase(ClientTestCase):
    # Every public method of Client, the request it makes, and whether
    # it hands back decoded JSON or the raw body.
    ENDPOINTS = [
        ('get_sources', (), 'GET', '/source', 'json'),
        ('get_source', ('ovirt',), 'GET', '/source/ovirt', 'json'),
        ('get_consoles', (), 'GET', '/console', 'json'),
        ('get_console', ('ovirt', 'uuid1'), 'GET', '/console/ovirt/uuid1', 'json'),
        ('get_console_audit', ('ovirt', 'uuid1', 50), 'GET',
         '/console/ovirt/uuid1/audit?limit=50', 'json'),
        ('get_console_direct_vv', ('ovirt', 'uuid1'), 'GET',
         '/console/direct/ovirt/uuid1/console.vv', 'text'),
        ('get_console_proxy_vv', ('ovirt', 'uuid1'), 'GET',
         '/console/proxy/ovirt/uuid1/console.vv', 'text'),
        ('console_terminate', ('ovirt', 'uuid1'), 'POST',
         '/console/ovirt/uuid1/terminate', 'json'),
        ('get_sessions', (), 'GET', '/session', 'json'),
        ('session_terminate', ('sess1',), 'POST', '/session/sess1/terminate', 'json'),
    ]

    # The two destructive endpoints, and the only rows above which are
    # not GET. Named here as well as in the table because the table
    # proves whatever it is set to: it carried 'GET' for both of these
    # from the day they were written until #56, and passed, while the
    # commands it was testing had been answered 405 by every Kerbside
    # since v0.5.0. A row is an expectation, and an expectation copied
    # from the code it tests asserts nothing.
    NON_GET_ENDPOINTS = [
        ('console_terminate', ('ovirt', 'uuid1')),
        ('session_terminate', ('sess1',)),
    ]

    def test_endpoints(self):
        for name, args, method, url, kind in self.ENDPOINTS:
            if kind == 'json':
                response = base.FakeResponse(body={'called': name})
                expected = {'called': name}
            else:
                response = base.FakeResponse(text='[virt-viewer]\n')
                expected = '[virt-viewer]\n'

            r = self.request(response)
            self.assertEqual(
                expected, getattr(self.client, name)(*args),
                'wrong return value from %s' % name)
            self.assertEqual(
                (method, BASE_URL + url), r.call_args[0],
                'wrong request from %s' % name)

    def test_no_endpoint_is_non_get_without_a_row_here(self):
        # A new non-GET endpoint needs a row in NON_GET_ENDPOINTS.
        self.assertEqual(
            {row[0] for row in self.ENDPOINTS if row[2] != 'GET'},
            {name for name, _ in self.NON_GET_ENDPOINTS})

    def test_the_terminate_endpoints_post(self):
        # Kerbside moved both terminate routes off GET so that
        # flask-jwt-extended's cookie CSRF check would cover them, and
        # answers a GET with 405 -- it has a test per route asserting
        # that, and kerbside's docs/development.md states it under
        # "Destructive actions". A GET here is not a cosmetic
        # difference: it is a command which cannot work.
        for name, args in self.NON_GET_ENDPOINTS:
            r = self.request(base.FakeResponse(body={'result': 'ok'}))
            getattr(self.client, name)(*args)
            self.assertEqual(
                'POST', r.call_args[0][0],
                '%s must POST: Kerbside answers a GET with 405' % name)

    def test_the_terminate_endpoints_send_no_body(self):
        # Both routes take their arguments from the URL, and the server
        # accepts a bodyless POST from a bearer token client -- which
        # is what its own test_bearer_post_needs_no_csrf_header sends.
        # A body would also bring a Content-Type with it, from
        # _actual_request_url, for the server to make nothing of.
        for name, args in self.NON_GET_ENDPOINTS:
            r = self.request(base.FakeResponse(body={'result': 'ok'}))
            getattr(self.client, name)(*args)
            self.assertIsNone(r.call_args[1]['data'], name)

    def test_every_public_method_is_covered(self):
        # A new endpoint added to Client without a row above fails here
        # rather than going untested.
        public = set()
        for name in dir(apiclient.Client):
            if name.startswith('_'):
                continue
            if not callable(getattr(apiclient.Client, name)):
                continue
            public.add(name)

        self.assertEqual(
            {'check_capability'} | {row[0] for row in self.ENDPOINTS}, public)

    def test_a_non_json_body_raises_invalid_from_every_endpoint(self):
        # Every endpoint which decodes JSON goes through
        # Client._request_json, so none of them can reach .json()
        # directly and raise a JSONDecodeError at the user. The .vv
        # endpoints are excluded because they return the body as text
        # and never decode it.
        for name, args, method, url, kind in self.ENDPOINTS:
            if kind != 'json':
                continue

            self.request(base.FakeResponse(text='<html>not json</html>'))
            e = self.assertRaises(
                apiclient.InvalidException, getattr(self.client, name), *args)
            self.assertIn(BASE_URL + url, str(e),
                          'wrong url in the message from %s' % name)

    def test_a_vv_endpoint_does_not_decode_its_body(self):
        # The counterpart: a .vv file is not JSON and must not be read
        # as any, so the helper above must not have been wired to these.
        # Driven off the table rather than naming a method, so that a
        # new raw-body endpoint is covered the day it is added.
        raw = [row for row in self.ENDPOINTS if row[4] == 'text']
        self.assertEqual(2, len(raw))

        for name, args, method, url, kind in raw:
            self.request(base.FakeResponse(text='[virt-viewer]\ntype=spice\n'))
            self.assertEqual(
                '[virt-viewer]\ntype=spice\n',
                getattr(self.client, name)(*args),
                '%s decoded its body' % name)

    def test_audit_limit_is_stringified(self):
        # The limit arrives from click as an int and is concatenated
        # into the query string, so it has to survive str().
        r = self.request(base.FakeResponse(body={}))
        self.client.get_console_audit('ovirt', 'uuid1', 200)
        self.assertTrue(r.call_args[0][1].endswith('/audit?limit=200'))

    def test_path_components_are_not_url_escaped(self):
        # Documenting current behaviour, not endorsing it: a source name
        # or console uuid is interpolated into the path verbatim, so a
        # value containing a slash or a query separator changes which
        # endpoint is called. Every value in practice comes from the
        # server's own listing, which is why this has not bitten.
        r = self.request(base.FakeResponse(body={}))
        self.client.get_source('one/../two')
        self.assertEqual(BASE_URL + '/source/one/../two', r.call_args[0][1])


class ResponseJsonTestCase(base.ApiClientStateTestCase):
    def test_json_is_returned(self):
        self.assertEqual(
            {'a': 1}, apiclient._response_json(
                base.FakeResponse(body={'a': 1}), BASE_URL))

    def test_a_json_array_is_returned(self):
        # /source, /console and /session all answer with an array, so
        # the helper must not insist on an object. The two callers which
        # index into the body check the shape themselves.
        self.assertEqual(
            [{'name': 'ovirt'}],
            apiclient._response_json(
                base.FakeResponse(body=[{'name': 'ovirt'}]), BASE_URL))

    def test_a_body_which_is_not_json_raises_invalid(self):
        e = self.assertRaises(
            apiclient.InvalidException, apiclient._response_json,
            base.FakeResponse(text='<html>nope</html>'), BASE_URL + '/source')
        self.assertIn(BASE_URL + '/source', str(e))
        self.assertIn('nope', str(e))

    def test_the_decode_error_is_kept_as_the_cause(self):
        e = self.assertRaises(
            apiclient.InvalidException, apiclient._response_json,
            base.FakeResponse(text='<html>'), BASE_URL)
        self.assertIsInstance(e.__cause__, ValueError)

    def test_an_empty_body_is_not_json_either(self):
        e = self.assertRaises(
            apiclient.InvalidException, apiclient._response_json,
            base.FakeResponse(text=''), BASE_URL)
        self.assertIn('(empty body)', str(e))

    def test_quote_body_false_leaves_the_body_out(self):
        # The authentication response takes this path: it is the one
        # body this module deliberately does not log, because a 200
        # without an access_token can still carry other secrets.
        e = self.assertRaises(
            apiclient.InvalidException, apiclient._response_json,
            base.FakeResponse(text='<html>Bearer sekrit</html>'),
            BASE_URL + '/auth', False)
        self.assertIn(BASE_URL + '/auth', str(e))
        self.assertNotIn('sekrit', str(e))
        self.assertIsInstance(e.__cause__, ValueError)

    def test_invalid_is_not_an_api_exception(self):
        # Deliberate: there is no status code to report, so it does not
        # fit APIException's constructor and gets its own handler in the
        # CLI group.
        self.assertFalse(
            issubclass(apiclient.InvalidException, apiclient.APIException))


class BodyExcerptTestCase(base.ApiClientStateTestCase):
    def test_empty(self):
        self.assertEqual('(empty body)', apiclient._body_excerpt(''))
        self.assertEqual('(empty body)', apiclient._body_excerpt(None))

    def test_whitespace_is_collapsed(self):
        # An HTML error page is mostly newlines and indentation, and the
        # message it ends up in is one line.
        self.assertEqual(
            'a b c', apiclient._body_excerpt('a\n   b\n\tc\n'))

    def test_long_bodies_are_truncated(self):
        excerpt = apiclient._body_excerpt('x' * 500)
        self.assertEqual(203, len(excerpt))
        self.assertTrue(excerpt.endswith('...'))

    def test_a_body_at_the_limit_is_not_truncated(self):
        self.assertEqual('x' * 200, apiclient._body_excerpt('x' * 200))

    def test_control_characters_are_replaced(self):
        # The excerpt reaches a terminal through LOG.error, and the body
        # is whatever the far end sent, so an escape sequence from a
        # hostile or compromised server must not be executed by it.
        self.assertEqual(
            '?[2J?[H cleared your screen',
            apiclient._body_excerpt('\x1b[2J\x1b[H cleared your screen'))
        self.assertEqual('a?b', apiclient._body_excerpt('a\x00b'))
        self.assertEqual('a?b', apiclient._body_excerpt('a\x7fb'))

    def test_printable_non_ascii_survives(self):
        # Only the unprintable characters go: an error page in another
        # language is still the useful part of the message.
        self.assertEqual('niño ©', apiclient._body_excerpt('niño ©'))

    def test_only_the_start_of_a_huge_body_is_examined(self):
        # Sliced before it is collapsed, so a multi-megabyte error page
        # is not copied twice to keep 200 characters of it.
        excerpt = apiclient._body_excerpt('y' * 5000000)
        self.assertEqual('y' * 200 + '...', excerpt)

    def test_the_slice_bounds_what_can_appear(self):
        # The visible edge of the slice above, and what pins it: four
        # times the limit of body is examined, so a word padded past
        # that is not in the excerpt even though the excerpt is short.
        self.assertEqual(
            'header',
            apiclient._body_excerpt('header' + ' ' * 1000 + 'footer'))

    def test_a_body_which_starts_with_whitespace_is_still_excerpted(self):
        # The slice above would otherwise report an empty excerpt for a
        # body whose first 800 characters are all indentation.
        self.assertEqual(
            'the actual message',
            apiclient._body_excerpt('\n' * 2000 + 'the actual message'))


class UserAgentTestCase(base.ApiClientStateTestCase):
    def setUp(self):
        super().setUp()
        apiclient.VERSION_CACHE = None

    def _hide_version_module(self):
        """Make "from kerbside_client import _version" raise ImportError.

        Both halves are needed. Once the submodule has been imported
        once -- and a tree that has been pip installed has been built,
        so it has been -- the import statement finds it as an attribute
        of the package and never consults sys.modules, so the attribute
        has to go too. The None in sys.modules is what stops the import
        machinery loading _version.py from disk again.
        """
        missing = object()
        existing = getattr(kerbside_client, '_version', missing)
        if existing is not missing:
            delattr(kerbside_client, '_version')
            self.addCleanup(setattr, kerbside_client, '_version', existing)

        patcher = mock.patch.dict(sys.modules, {'kerbside_client._version': None})
        patcher.start()
        self.addCleanup(patcher.stop)

    def _fake_version_module(self, version):
        module = types.ModuleType('kerbside_client._version')
        module.version = version
        patcher = mock.patch.object(
            kerbside_client, '_version', module, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_without_a_version_module(self):
        # A checkout that has never been built has no _version.py, and
        # the user agent says so rather than failing.
        self._hide_version_module()
        self.assertEqual(
            'Mozilla/5.0 (Ubuntu; Linux x86_64) '
            'Kerbside/unreleased development version',
            apiclient.get_user_agent())

    def test_with_a_version_module(self):
        self._fake_version_module('1.2.3')
        self.assertEqual(
            'Mozilla/5.0 (Ubuntu; Linux x86_64) Kerbside/1.2.3',
            apiclient.get_user_agent())

    def test_the_version_is_cached(self):
        self._fake_version_module('1.2.3')
        apiclient.get_user_agent()
        self.assertEqual('1.2.3', apiclient.VERSION_CACHE)

        # The module is unreachable now, and the cached value is still
        # what the user agent reports: the import happens once per
        # process, not once per request.
        self._hide_version_module()
        self.assertEqual(
            'Mozilla/5.0 (Ubuntu; Linux x86_64) Kerbside/1.2.3',
            apiclient.get_user_agent())
