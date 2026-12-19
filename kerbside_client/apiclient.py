import json
import logging
import os
import requests
import time


LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)


class UnconfiguredException(Exception):
    pass


class IncapableException(Exception):
    pass


class InvalidException(Exception):
    """A response arrived, but it was not one this client can read.

    A 200 whose body is not JSON, or a successful authentication with
    no token in it. Both mean something which is not Kerbside answered
    -- a login portal, or a proxy's error page served with the wrong
    status -- so there is no status code worth carrying and this is not
    an APIException.
    """


class APIException(Exception):
    def __init__(self, message, method, url, status_code, text):
        super().__init__(message)
        self.message = message
        self.method = method
        self.url = url
        self.status_code = status_code
        self.text = text

    def __reduce__(self):
        # args holds only the message, so the default reconstruction
        # would call the constructor with one argument. The instance
        # dict restores anything the constructor did not set.
        return (self.__class__, (self.message, self.method, self.url,
                                 self.status_code, self.text),
                self.__dict__)


class RequestMalformedException(APIException):
    pass


class UnauthenticatedException(APIException):
    pass


class UnauthorizedException(APIException):
    pass


class ResourceNotFoundException(APIException):
    pass


class InternalServerError(APIException):
    pass


class APIUnreachableException(APIException):
    """The request never produced a response at all.

    A refused connection, a hostname that does not resolve, a TLS
    failure, a timeout: whatever requests raises instead of answering.
    It subclasses APIException so that a caller catching that keeps
    catching every failure of a request, but there was no response, so
    status_code is None and text carries the underlying error rather
    than a body.
    """


STATUS_CODES_TO_ERRORS = {
    400: RequestMalformedException,
    401: UnauthenticatedException,
    403: UnauthorizedException,
    404: ResourceNotFoundException,
    500: InternalServerError,
}


def _body_excerpt(text, limit=200):
    """As much of a response body as belongs in a one line message.

    An error page from a proxy or a load balancer is HTML and can run
    to kilobytes, so it is collapsed to a single line and truncated.
    The first of it is the part worth keeping: a title or a server
    banner usually names whatever answered instead of Kerbside.

    The body is whatever the far end sent, and the excerpt ends up on a
    terminal through LOG.error, so two things happen before it is
    returned. It is sliced before it is collapsed, because collapsing a
    multi-megabyte error page to keep 200 characters of it copies the
    whole thing twice on a path which is already failing. And every
    character which is not printable is replaced, because a hostile or
    compromised server could otherwise put an escape sequence on the
    user's terminal.
    """
    if not text:
        return '(empty body)'

    # Four times the limit is slack enough for the whitespace an HTML
    # page indents with. A slice that is nothing but whitespace falls
    # back to the whole body rather than claiming it was empty.
    collapsed = ' '.join(text[:limit * 4].split())
    if not collapsed:
        collapsed = ' '.join(text.split())
    collapsed = ''.join(
        c if c.isprintable() else '?' for c in collapsed)

    if len(collapsed) <= limit:
        return collapsed
    return collapsed[:limit] + '...'


def _response_json(r, url, quote_body=True):
    """The body of a response as JSON, or InvalidException.

    Every response this client reads as JSON comes through here.
    requests raises its own JSONDecodeError on a body that will not
    parse, and the json module raises one which is not the same class,
    so both are caught as ValueError -- their common ancestor and the
    only thing the two versions agree on.

    quote_body=False leaves the excerpt out of the message, for the
    authentication response: see _authenticate().

    What the body decodes *to* is not checked here, because a JSON
    array is a legitimate response from this API -- /source and /console
    return one, and /session an object keyed by session id. A caller
    that needs an object says so itself, which is why the two that
    index into the body check it.
    """
    try:
        return r.json()
    except ValueError as e:
        if not quote_body:
            raise InvalidException('%s did not return JSON' % url) from e
        raise InvalidException(
            '%s did not return JSON: %s' % (url, _body_excerpt(r.text))) from e


class Client(object):
    def __init__(self, base_url=None, logger=None, verbose=False, token=None):
        global LOG
        if verbose:
            LOG.setLevel(logging.DEBUG)
        if logger:
            LOG = logger

        if not base_url:
            raise UnconfiguredException(
                'You have not specified the server to communicate with')

        self.base_url = base_url
        self.cached_auth = None

        # A bearer token the caller already holds, used instead of
        # logging in with OS_USERNAME and OS_PASSWORD. Not copied into
        # cached_auth here: the first request's redirect probe is keyed
        # on cached_auth being empty, and it has to run either way.
        self.token = token

        # Request capabilities information
        self._collect_capabilities()

    def _collect_capabilities(self):
        # Through _actual_request_url rather than a requests call of its
        # own. That method maps the status code, and this probe was the
        # only request in the client which skipped the mapping -- so a
        # 502 or 503 from a proxy in front of the API used to reach
        # .json() as an HTML error page and raise from there. It is also
        # the first request any command makes, which made it the most
        # likely request to fail and the one worst equipped to say so.
        r = self._actual_request_url('GET', '')
        self.root_json = _response_json(r, self.base_url)

        # The root document is indexed below, so it has to be an object.
        # A JSON array or scalar here is something which is not Kerbside
        # answering on this host, and is the same class of failure as a
        # body which does not parse at all -- not an AttributeError at
        # the user.
        if not isinstance(self.root_json, dict):
            raise InvalidException(
                '%s did not return a JSON object: %s'
                % (self.base_url, _body_excerpt(r.text)))

        self.capabilities = self.root_json.get('capabilities', [])
        LOG.debug('Collected capabilities: %s' % self.capabilities)

    def check_capability(self, capability_string):
        return capability_string in self.capabilities

    def _actual_request_url(self, method, url, data=None,
                            allow_redirects=True):
        url = self.base_url + url

        h = {
            'Authorization': self.cached_auth,
            'User-Agent': get_user_agent(),
            'Accept': 'application/json'
            }
        if data:
            h['Content-Type'] = 'application/json'
            data = json.dumps(data, indent=4, sort_keys=True)

        start_time = time.time()
        try:
            r = requests.request(method, url, data=data, headers=h,
                                 allow_redirects=allow_redirects)
        except requests.exceptions.RequestException as e:
            # Wrapped here rather than left to the caller so that an
            # embedder catching APIException does not have to catch
            # requests' hierarchy as well. Which HTTP library this
            # module uses is its own business.
            raise APIUnreachableException(
                'API unreachable', method, url, None, str(e)) from e
        end_time = time.time()

        LOG.debug('-------------------------------------------------------')
        LOG.debug('API client requested: %s %s' % (method, url))
        if data:
            LOG.debug('Data:\n    %s' % '\n    '.join(data.split('\n')))
        for h in r.history:
            LOG.debug('URL request history: %s --> %s %s'
                      % (h.url, h.status_code, h.headers.get('Location')))
        LOG.debug('API client response: code = %s (took %.02f seconds)'
                  % (r.status_code, (end_time - start_time)))

        if r.text:
            try:
                pretty = json.dumps(json.loads(r.text), indent=4, sort_keys=True)
                LOG.debug('Data:\n    %s' % '\n    '.join(pretty.split('\n')))
            except Exception:
                LOG.debug('Text:\n    %s' % '\n    '.join(r.text.split('\n')))
        LOG.debug('-------------------------------------------------------')

        if r.status_code in STATUS_CODES_TO_ERRORS:
            raise STATUS_CODES_TO_ERRORS[r.status_code](
                'API request failed', method, url, r.status_code, r.text)

        acceptable = [200]
        if not allow_redirects:
            acceptable.append(301)
        if r.status_code not in acceptable:
            raise APIException(
                'API request failed', method, url, r.status_code, r.text)
        return r

    def _authenticate(self):
        if self.token:
            LOG.debug('Using the supplied bearer token, contents not logged')
            return 'Bearer %s' % self.token

        LOG.debug('Authentication request made, contents not logged')
        auth_url = self.base_url + '/auth'
        try:
            r = requests.request(
                'POST', auth_url,
                data=json.dumps(
                    {
                        'username': os.environ.get('OS_USERNAME', None),
                        'password': os.environ.get('OS_PASSWORD', None)
                    }),
                headers={
                    'Content-Type': 'application/json',
                    'User-Agent': get_user_agent(),
                    'Accept': 'application/json'
                    })
        except requests.exceptions.RequestException as e:
            raise APIUnreachableException(
                'API unreachable', 'POST', auth_url, None, str(e)) from e

        if r.status_code != 200:
            raise UnauthenticatedException('API unauthenticated', 'POST', auth_url,
                                           r.status_code, r.text)

        # A 200 from something which is not Kerbside -- a login portal
        # answering every path -- parses as JSON and has no token in it.
        #
        # Neither failure below quotes the body, although every other
        # failure in this module does, and this is the one request whose
        # contents are deliberately kept out of the debug log above. A
        # response with no access_token can still carry a refresh token,
        # a session identifier or a differently named token from
        # whatever answered, and these messages go to stderr and into
        # pasted bug reports. The URL is enough to say what failed.
        body = _response_json(r, auth_url, quote_body=False)
        if not isinstance(body, dict) or 'access_token' not in body:
            raise InvalidException('%s returned no access token' % auth_url)
        return 'Bearer %s' % body['access_token']

    def _request_url(self, method, url, data=None):
        # NOTE(mikal): if we are not authenticated, probe the base_url looking
        # for redirections. If we are redirected, rewrite our base_url to the
        # redirection target.
        if not self.cached_auth:
            probe = self._actual_request_url('GET', '', allow_redirects=False)
            if probe.status_code == 301:
                LOG.debug('API server redirects to %s' % probe.headers['Location'])
                self.base_url = probe.headers['Location']
            self.cached_auth = self._authenticate()

        try:
            return self._actual_request_url(method, url, data=data)
        except UnauthenticatedException:
            # A supplied token cannot be renewed, and logging in instead
            # would post whatever OS_USERNAME holds -- usually nothing --
            # and report /auth's refusal rather than the server's reason
            # for rejecting the token.
            if self.token:
                raise
            self.cached_auth = self._authenticate()
            return self._actual_request_url(method, url, data=data)

    def _request_json(self, method, url, data=None):
        """A request whose response body is read as JSON.

        Every endpoint but the two which return a .vv file goes through
        here, so that none of them calls .json() directly and skips the
        InvalidException the helper raises.
        """
        r = self._request_url(method, url, data=data)
        return _response_json(r, self.base_url + url)

    def get_sources(self):
        return self._request_json('GET', '/source')

    def get_source(self, name):
        return self._request_json('GET', '/source/' + name)

    def get_consoles(self):
        return self._request_json('GET', '/console')

    def get_console(self, source, uuid):
        return self._request_json('GET', '/console/' + source + '/' + uuid)

    def get_console_audit(self, source, uuid, limit):
        return self._request_json('GET', '/console/' + source + '/' + uuid +
                                  '/audit?limit=' + str(limit))

    def get_console_direct_vv(self, source, uuid):
        r = self._request_url('GET', '/console/direct/' + source + '/' + uuid +
                              '/console.vv')
        return r.text

    def get_console_proxy_vv(self, source, uuid):
        r = self._request_url('GET', '/console/proxy/' + source + '/' + uuid +
                              '/console.vv')
        return r.text

    def console_terminate(self, source, uuid):
        # POST, like session_terminate() below, because that is what
        # Kerbside accepts: both routes moved off GET so that
        # flask-jwt-extended's cookie CSRF check would cover them, which
        # it applies only to the methods in JWT_CSRF_METHODS. A GET is
        # answered 405, and the server has a test per route asserting
        # that. No CSRF token is needed here -- this client sends the
        # JWT in an Authorization header rather than a cookie, and the
        # double-submit check does not apply to a header.
        return self._request_json('POST', '/console/' + source + '/' + uuid +
                                  '/terminate')

    def get_sessions(self):
        return self._request_json('GET', '/session')

    def session_terminate(self, session_id):
        return self._request_json('POST', '/session/' + session_id + '/terminate')


VERSION_CACHE = None


def get_user_agent():
    global VERSION_CACHE

    if not VERSION_CACHE:
        try:
            from kerbside_client import _version
            ks_version = VERSION_CACHE = _version.version
        except ImportError:
            ks_version = VERSION_CACHE = 'unreleased development version'
    else:
        ks_version = VERSION_CACHE

    return 'Mozilla/5.0 (Ubuntu; Linux x86_64) Kerbside/%s' % ks_version
