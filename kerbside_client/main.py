import click
import datetime
import json
import logging
import os
from prettytable import PrettyTable
from shakenfist_utilities import logs
import shlex
import stat
import subprocess
import sys
import tempfile

from kerbside_client import apiclient


LOG = logs.setup_console(__name__)
logging.basicConfig(level=logging.INFO)
logging.getLogger(__name__).propagate = False
CLIENT = None

# What a session's derived columns say when the server could not fill
# them: the three taken from a channel when it has none, and the three
# naming its console when the server no longer knows which console that
# is. It is this in the --simple output as well as the pretty table, so
# a script reading that format has to tolerate it in the created column
# rather than assuming an epoch. See _session_columns() and
# _session_console().
UNKNOWN = '-'


class GroupCatchExceptions(click.Group):
    def __call__(self, *args, **kwargs):
        try:
            return self.main(*args, **kwargs)

        except apiclient.RequestMalformedException as e:
            LOG.error('Malformed Request: %s' % error_text(e.text))
            sys.exit(1)

        except apiclient.UnauthenticatedException as e:
            LOG.error('Not authenticated: %s' % error_text(e.text))
            sys.exit(1)

        except apiclient.UnauthorizedException as e:
            LOG.error('Not authorized: %s' % error_text(e.text))
            sys.exit(1)

        except apiclient.ResourceNotFoundException as e:
            LOG.error('Resource not found: %s' % error_text(e.text))
            sys.exit(1)

        except apiclient.InternalServerError as e:
            # Print the whole body since the server should not fail.
            LOG.error('Internal Server Error: %s' % _printable(e.text))
            sys.exit(1)

        except apiclient.UnconfiguredException as e:
            LOG.error('Not configured: %s' % e)
            sys.exit(1)

        except apiclient.IncapableException as e:
            # Nothing in this repository raises this: check_capability()
            # returns a bool and no caller turns it into an exception.
            # It is public, so an embedder may, and the walk in
            # test_main.py requires a handler for every exception class
            # apiclient defines -- a class with no handler is a
            # traceback waiting for its first raise site.
            LOG.error('Server is not capable: %s' % e)
            sys.exit(1)

        except apiclient.APIUnreachableException as e:
            # Before the bare APIException below, which it subclasses.
            # There is no status code to report and e.text is the
            # transport error rather than a body, so it cannot use that
            # handler's wording.
            LOG.error('Cannot reach the API at %s: %s' % (e.url, e.text))
            sys.exit(1)

        except apiclient.InvalidException as e:
            # The exception names the URL and quotes the start of what
            # arrived, so there is nothing to add here.
            LOG.error('Invalid response: %s' % e)
            sys.exit(1)

        except apiclient.APIException as e:
            # Last, because every exception above is one of these. An
            # unmapped status is by definition one we did not expect, so
            # the body is printed whole as InternalServerError does
            # rather than through error_text(): there is no reason to
            # think a proxy's error page has an 'error' key to find.
            LOG.error('API error %s: %s' % (e.status_code, _printable(e.text)))
            sys.exit(1)


MAX_ERROR_CHARS = 2000


def _printable(text):
    """Server-supplied text, bounded and made safe to print.

    Anything not printable becomes '?' so an escape sequence cannot reach the
    terminal. Newlines and tabs are kept because a server's error can
    legitimately be multi-line. The slice comes first so a huge error page is
    not walked character by character.
    """
    text = str(text)
    suffix = ''
    if len(text) > MAX_ERROR_CHARS:
        text = text[:MAX_ERROR_CHARS]
        suffix = '...'
    return ''.join(
        c if c.isprintable() or c in '\n\t' else '?' for c in text) + suffix


def error_text(json_text):
    """The server's 'error' message if the body has one, else the body, made printable."""
    if json_text is None:
        return None

    text = json_text
    try:
        err = json.loads(json_text)
        if 'error' in err:
            text = err['error']
    except Exception:
        pass

    return _printable(text)


@click.group(cls=GroupCatchExceptions)
@click.option('--pretty', 'output', flag_value='pretty', default=True)
@click.option('--simple', 'output', flag_value='simple')
@click.option('--json', 'output', flag_value='json')
@click.option('--verbose/--no-verbose', default=False)
@click.option('--apiurl', envvar='KERBSIDE_API_URL', default=None)
@click.option('--token', envvar='KERBSIDE_TOKEN', default=None,
              help='A bearer token to use instead of logging in with OS_USERNAME and OS_PASSWORD. '
                   'Prefer KERBSIDE_TOKEN: an option is visible to every user in the process list.')
@click.pass_context
def cli(ctx, output, verbose, apiurl, token):
    if not ctx.obj:
        ctx.obj = {}
    ctx.obj['OUTPUT'] = output
    ctx.obj['VERBOSE'] = verbose

    if verbose:
        LOG.setLevel(logging.DEBUG)
        LOG.debug('Set log level to DEBUG')
    else:
        LOG.setLevel(logging.INFO)

    # Deliberately not constructed here. See _client().
    ctx.obj['APIURL'] = apiurl
    ctx.obj['TOKEN'] = token


def _client(ctx):
    """The API client, constructed when a command first asks for one.

    The group callback cannot build it. Click runs that callback before
    dispatching to any subcommand, and constructing a Client probes the
    server for its capabilities -- so building one there made every
    command need a reachable Kerbside, including "version", which asks
    the client nothing and could not be run without a server at all.

    Commands therefore ask for the client at the point they need it.
    Purely local work does not pay for a round trip, and a command that
    does need the server fails on the request it was going to make
    anyway rather than before click has worked out what was asked for.

    The client is cached on the context and published as the module
    global for embedders, which is what the callback used to do.
    """
    global CLIENT

    # Presence, not truthiness: a client that defined __bool__ or
    # __len__ -- a future wrapper, or a stand-in in a test -- could be
    # falsy while cached, and rebuilding it means a capability probe per
    # call. APIURL and TOKEN are indexed rather than fetched with .get()
    # because the group callback always sets them, so a missing key is
    # a programming error worth raising rather than a silent None.
    if ctx.obj.get('CLIENT') is None:
        CLIENT = apiclient.Client(
            base_url=ctx.obj['APIURL'], logger=LOG, token=ctx.obj['TOKEN'])
        ctx.obj['CLIENT'] = CLIENT
        LOG.debug('Client for %s constructed' % ctx.obj['APIURL'])

    return ctx.obj['CLIENT']


@click.group(help='Source commands')
def source():
    pass


@source.command(
    name='list', help='Output information about the configured console sources')
@click.pass_context
def list_sources(ctx):
    sources = _client(ctx).get_sources()
    if ctx.obj['OUTPUT'] == 'json':
        print(json.dumps(sources, indent=4, sort_keys=True))
        return

    if ctx.obj['OUTPUT'] == 'simple':
        print('name,type,last seen,seen by,errored')
        for s in sources:
            last_seen = datetime.datetime.fromtimestamp(s['last_seen'])
            print('%s,%s,%s,%s,%s'
                  % (s['name'], s['type'], last_seen, s['seen_by'],
                     s['errored']))
        return

    x = PrettyTable()
    x.field_names = ['name', 'type', 'last seen', 'seen by', 'errored']
    for s in sources:
        last_seen = datetime.datetime.fromtimestamp(s['last_seen'])
        x.add_row([s['name'], s['type'], last_seen, s['seen_by'], s['errored']])
    print(x)


@source.command(
    name='show', help='Output detailed information about a specific console source')
@click.argument('name', type=click.STRING)
@click.pass_context
def show_source(ctx, name):
    source = _client(ctx).get_source(name)

    if ctx.obj['OUTPUT'] == 'json':
        print(json.dumps(source, indent=4, sort_keys=True))
        return

    if ctx.obj['OUTPUT'] == 'simple':
        format = '%s:%s'
    else:
        format = '%-20s: %s'

    for field, field_pretty in [
            ('name', 'Name'),
            ('errored', 'Errored'), ('flavor', 'Flavors'),
            ('last_seen', 'Last seen'),
            ('project_domain_id', 'Project domain ID'),
            ('project_name', 'Project name'), ('seen_by', 'Seen by'),
            ('type', 'Type'), ('url', 'URL'),
            ('user_domain_id', 'User domain ID'), ('username', 'Username')]:
        if source.get(field):
            if field == 'flavor':
                print(format % (field_pretty,
                                ', '.join(source.get(field).split(';'))))
            elif field == 'last_seen':
                print(format % (field_pretty,
                                datetime.datetime.fromtimestamp(source.get(field))))
            else:
                print(format % (field_pretty, source.get(field)))

    if not source['ca_cert']:
        print(format % ('CA Certificate', 'none'))
    else:
        print('CA certificate:')
        for line in source['ca_cert'].split('\n'):
            print('     %s' % line)


@click.group(help='Console commands')
def console():
    pass


@console.command(name='list', help='List the discovered consoles')
@click.pass_context
def list_consoles(ctx):
    consoles = _client(ctx).get_consoles()
    if ctx.obj['OUTPUT'] == 'json':
        print(json.dumps(consoles, indent=4, sort_keys=True))
        return

    if ctx.obj['OUTPUT'] == 'simple':
        print('uuid,name,source,discovered,token count,sessions')
        for c in consoles:
            discovered = datetime.datetime.fromtimestamp(c['discovered'])
            print('%s,%s,%s,%s,%s,%s'
                  % (c['uuid'], c['name'], c['source'], discovered, c['token_count'],
                     ';'.join(c['sessions'])))
        return

    x = PrettyTable()
    x.field_names = ['uuid', 'name', 'source', 'discovered', 'token count', 'sessions']
    for c in consoles:
        discovered = datetime.datetime.fromtimestamp(c['discovered'])
        x.add_row([c['uuid'], c['name'], c['source'], discovered, c['token_count'],
                  '\n'.join(c['sessions'])])
    print(x)


@console.command(
    name='show', help='Output detailed information about a specific console')
@click.argument('source', type=click.STRING)
@click.argument('uuid', type=click.STRING)
@click.pass_context
def show_console(ctx, source, uuid):
    c = _client(ctx).get_console(source, uuid)

    if ctx.obj['OUTPUT'] == 'json':
        print(json.dumps(c, indent=4, sort_keys=True))
        return

    if ctx.obj['OUTPUT'] == 'simple':
        format = '%s:%s'
    else:
        format = '%-20s: %s'

    for field, field_pretty in [
            ('name', 'Name'), ('uuid', 'UUID'), ('source', 'Source'),
            ('discovered', 'Discovered'), ('host_subject', 'Host subject'),
            ('hypervisor', 'Hypervisor'), ('hypervisor_ip', 'Hypervisor IP'),
            ('insecure_port', 'Insecure VDI port'), ('secure_port', 'Secure VDI port'),
            ('token_count', 'Token Count')]:
        if c.get(field):
            if field == 'discovered':
                print(format % (field_pretty,
                                datetime.datetime.fromtimestamp(c.get(field))))
            else:
                print(format % (field_pretty, c.get(field)))

    if not c['sessions']:
        print(format % ('Sessions', 'none'))
    else:
        print('Sessions:')
        for s in c['sessions']:
            print('     %s' % s)


@console.command(
    name='audit', help='Output audit information for a specific console')
@click.argument('source', type=click.STRING)
@click.argument('uuid', type=click.STRING)
@click.option(
    '-l', '--limit', default=200, help='The number of audit events to return')
@click.pass_context
def audit_console(ctx, source, uuid, limit):
    c = _client(ctx).get_console_audit(source, uuid, limit)

    if ctx.obj['OUTPUT'] == 'json':
        print(json.dumps(c, indent=4, sort_keys=True))
        return

    print('There are %d audit events, displaying %d'
          % (c['total'], len(c['audit'])))
    print()

    if ctx.obj['OUTPUT'] == 'simple':
        print('timestamp,node,pid,session_id,channel,message')
        for a in c['audit']:
            print('%s,%s,%s,%s,%s,%s'
                  % (a['timestamp'], a['node'], a['pid'], a['session_id'], a['channel'],
                     a['message']))
        return

    x = PrettyTable()
    x.align = 'l'
    x.field_names = ['timestamp', 'node', 'pid', 'session_id', 'channel', 'message']
    for a in c['audit']:
        ts = datetime.datetime.fromtimestamp(a['timestamp'])
        x.add_row([ts, a['node'], a['pid'], a['session_id'], a['channel'],
                   a['message']])
    print(x)


def _vv_helper(execute, output, vv):
    # Writing the file and launching the viewer are the same two steps
    # whether the caller named a destination or not, so they happen
    # once here. They used to be written out per branch, and the copy in
    # the --output branch referred to the temporary file's name, which
    # only the other branch ever bound.
    #
    # We don't use NamedTemporaryFile as a context manager as the .vv
    # file will also attempt to clean up the file.
    path = output
    if not path:
        (temp_handle, path) = tempfile.mkstemp()
        os.close(temp_handle)

    try:
        # The file holds a single use console token, so it is 0600
        # whichever branch named it. mkstemp() already creates the
        # temporary one that way; a path the caller named is opened
        # here, and may exist already at any mode, so the mode is set
        # on the descriptor rather than left to O_CREAT -- which is
        # ignored for a file that already exists, and would otherwise
        # leave a token world readable at the process umask.
        #
        # Only a regular file, though. --output can name a device or a
        # pipe -- "-o /dev/stdout --execute none" is a reasonable way to
        # ask for the file's contents -- and those have no mode of ours
        # to protect, while chmod on one is usually not permitted.
        with os.fdopen(
                os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                        0o600), 'w') as f:
            if stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                os.fchmod(f.fileno(), 0o600)
            f.write(vv)

        if execute != 'none':
            # execute is a command line and may carry its own arguments,
            # so it goes to the shell as written. path is a single
            # argument that the caller supplied with --output, so it is
            # quoted: unquoted, an ordinary space in it split it into two
            # arguments and a ';' or '$(...)' in it ran.
            p = subprocess.run(
                '%s %s' % (execute, shlex.quote(path)), shell=True)
            LOG.debug(
                'Viewer process exited with %d return code' % p.returncode)
    finally:
        # The temporary file goes as soon as the viewer has read it. A
        # path the caller asked for is theirs to keep -- and to clean up.
        if not output and os.path.exists(path):
            os.unlink(path)


@console.command(name='direct', help='Connect directly to a console')
@click.argument('source', type=click.STRING)
@click.argument('uuid', type=click.STRING)
@click.option(
    '-e', '--execute', default='remote-viewer',
    help='The program to open the .vv file with, use "none" to not use a program.')
@click.option(
    '-o', '--output', default=None,
    help='Where to write the .vv file, leave empty to use a temporary file.')
@click.pass_context
def direct_console(ctx, source, uuid, execute, output):
    vv = _client(ctx).get_console_direct_vv(source, uuid)
    _vv_helper(execute, output, vv)


@console.command(name='proxy', help='Connect via the proxy to a console')
@click.argument('source', type=click.STRING)
@click.argument('uuid', type=click.STRING)
@click.option(
    '-e', '--execute', default='remote-viewer',
    help='The program to open the .vv file with, use "none" to not use a program.')
@click.option(
    '-o', '--output', default=None,
    help='Where to write the .vv file, leave empty to use a temporary file.')
@click.pass_context
def proxy_console(ctx, source, uuid, execute, output):
    vv = _client(ctx).get_console_proxy_vv(source, uuid)
    _vv_helper(execute, output, vv)


@console.command(name='terminate', help='Terminate all sessions to this console')
@click.argument('source', type=click.STRING)
@click.argument('uuid', type=click.STRING)
@click.pass_context
def terminate_console(ctx, source, uuid):
    _client(ctx).console_terminate(source, uuid)


@click.group(help='Session commands')
def session():
    pass


def _session_columns(session_id, session, format_created):
    """The columns of a session's row taken from its channels, plus its id.

    A session has a channel per SPICE channel type, each opened at a
    slightly different moment. The row reports when the session began
    -- the earliest of them -- along with the session id and client
    address that same channel carries, so that the address shown is the
    one the timestamp describes. Minimising the timestamp across the
    channels while taking the other two columns from whatever the loop
    had left bound reported a mix of two channels whenever they
    disagreed, and raised UnboundLocalError on a session with none.

    An empty channels list is a real, if brief, state -- a session torn
    down between the server building its response and this printing it
    -- so such a session gets a row with these three columns reading
    UNKNOWN ('-') rather than taking the whole listing down with
    it. That sentinel appears in the --simple output too, so a script
    reading the created column there cannot assume an epoch. The
    session id is the channel's when there is one, otherwise
    session_id, the key the listing is keyed by.

    Channels that share the earliest timestamp are a tie min() breaks
    by list order, which is the order the server sent. Any of them
    describes the session's start equally well, so which one is
    arbitrary but has to be consistent across the three columns, and
    taking them from one channel is what makes it so.

    format_created is how the caller wants the timestamp rendered, and
    is the only thing the two human formats disagree about: the simple
    format reports the raw epoch and the pretty one a local datetime.
    """
    channels = session.get('channels') or []
    if not channels:
        return (session_id, UNKNOWN, UNKNOWN)

    chan = min(channels, key=lambda c: c['created'])
    return (chan['session_id'], format_created(chan['created']),
            chan['client_ip'])


def _session_console(session):
    """The columns of a session's row which name the console it is for.

    The server builds a session from the console token that minted it
    and then attaches the channels, so a session whose token has gone
    while its channels have not arrives as a channels list and nothing
    else -- no source, no name, no uuid. Kerbside's own
    reap_expired_tokens() refuses to reap a token while the session has
    channels open, saying it would otherwise "lose the mapping between
    a session id and the console it is for", but remove_session() has
    no such check and is what the terminate routes call. So the window
    is the gap between terminating a session and the proxy tearing the
    relay down.

    Indexing those three took the whole listing down on one such
    session rather than losing its row, which is the same fault, and
    the same fix, as the empty channels list in _session_columns()
    above: report what is known and mark the rest UNKNOWN. A session
    the server cannot name is still worth a row -- its channels say
    where it is connected from, which is what an operator looking at
    this listing is usually after.
    """
    return tuple(session.get(field) or UNKNOWN
                 for field in ('source', 'name', 'uuid'))


@session.command(name='list', help='List all active proxy sessions')
@click.pass_context
def list_sessions(ctx):
    sessions = _client(ctx).get_sessions()
    if ctx.obj['OUTPUT'] == 'json':
        print(json.dumps(sessions, indent=4, sort_keys=True))
        return

    if ctx.obj['OUTPUT'] == 'simple':
        print('source,name,console uuid,session id,created,client ip')
        for s in sessions:
            (source, name, uuid) = _session_console(sessions[s])
            (session_id, created, client_ip) = _session_columns(
                s, sessions[s], str)
            print('%s,%s,%s,%s,%s,%s'
                  % (source, name, uuid, session_id, created, client_ip))
        return

    x = PrettyTable()
    x.field_names = ['source', 'name', 'console uuid', 'session id', 'created',
                     'client ip']
    for s in sessions:
        (source, name, uuid) = _session_console(sessions[s])
        (session_id, created, client_ip) = _session_columns(
            s, sessions[s], datetime.datetime.fromtimestamp)
        x.add_row([source, name, uuid, session_id, created, client_ip])
    print(x)


@session.command(name='show', help='Show details of a specific session')
@click.argument('session', type=click.STRING)
@click.pass_context
def show_session(ctx, session):
    sessions = _client(ctx).get_sessions()
    s = sessions.get(session)
    if ctx.obj['OUTPUT'] == 'json':
        print(json.dumps(s, indent=4, sort_keys=True))
        return

    # json renders a miss as null and exits 0, an established contract a
    # script can read. The human formats have no row to print, so they
    # say so and exit 1.
    if s is None:
        LOG.error('Session %s not found' % session)
        sys.exit(1)

    # get_sessions() is keyed by session id, and each value is
    # {source, name, uuid, channels}. Both human formats below render a
    # row per channel, so they iterate that list and not the dict that
    # holds it -- iterating the dict walked its four key strings.
    if ctx.obj['OUTPUT'] == 'simple':
        print('channel type,client ip,client port,created,node,pid')
        for chan in s.get('channels') or []:
            print('%s,%s,%s,%s,%s,%s'
                  % (chan['channel_type'], chan['client_ip'], chan['client_port'],
                     chan['created'], chan['node'], chan['pid']))
        return

    x = PrettyTable()
    x.field_names = ['channel type', 'client ip', 'client port', 'created',
                     'node', 'pid']
    for chan in s.get('channels') or []:
        created = datetime.datetime.fromtimestamp(chan['created'])
        x.add_row([chan['channel_type'], chan['client_ip'], chan['client_port'],
                   created, chan['node'], chan['pid']])
    print(x)


@session.command(name='terminate', help='Terinate a specific session')
@click.argument('session', type=click.STRING)
@click.pass_context
def terminate_session(ctx, session):
    _client(ctx).session_terminate(session)


@cli.command(name='version', help='Output the version of the client')
@click.pass_context
def version(ctx):
    print(apiclient.get_user_agent())


cli.add_command(source)
cli.add_command(console)
cli.add_command(session)
cli.add_command(version)
