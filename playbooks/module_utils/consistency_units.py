"""Governed start, proof and stop of the data units that live on the host's data volumes.

Contrato do desenho bancos (passo 7 da troca e do rollback). Roda como root, pelo módulo
samurai_consistency, numa lista fechada de unidades recebida no comando. Não recebe senha:
o acesso ao banco é o local do sistema operacional (peer/socket). Sem esse acesso, a prova
sai como "não medida". Nada de conteúdo do banco ou do cliente entra em log, evidência ou
diário: só nomes de unidade, estados de systemd e classificações.
"""
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

UNIT_ACTIONS = frozenset({'start_data_units', 'prove_data_units', 'stop_data_units'})
MAX_UNITS = 8
MAX_MOUNTS = 16
MAX_TRIGGERS = 4
ENABLEMENTS = frozenset({'enabled', 'static', 'indirect'})
UNIT_PATTERN = re.compile(r'[A-Za-z0-9][A-Za-z0-9@._:\\-]{0,254}\.service')
TRIGGER_PATTERN = re.compile(r'[a-z0-9][a-z0-9@._-]{0,95}\.(socket|timer)')
# A mesma regra de shared/database_units.py, que o host não alcança: tests/test_rhel_consistency_data_units.py compara.
DATABASE_UNIT = re.compile(r'(?:(?P<postgresql>postgresql(?:-\d+)?)|(?P<mariadb>mariadb|mysqld?))(?:@[^/]+)?\.service')
# Só estas atendem no socket padrão do cliente. Unidade versionada ou de instância pode dividir o host com outra.
DEFAULT_SOCKET_UNITS = frozenset({'postgresql.service', 'mariadb.service', 'mysqld.service', 'mysql.service'})
# Prazos próprios: o MariaDB declara TimeoutStartUSec=5min; o orçamento de 90 s da ativação não serve.
START_WAIT_SECONDS = {'postgresql': 300, 'mariadb': 360, 'generic': 120}
STOP_WAIT_SECONDS = 360
POLL_SECONDS = 2
SETTLE_SECONDS = 10
PG_STATE_SQL = 'select pg_is_in_recovery()'
# Transação que grava e confirma; a tabela temporária some no commit. Rastro: WAL e catálogo.
PG_WRITE_SQL = ('BEGIN; CREATE TEMP TABLE samurai_prova_escrita (v int) ON COMMIT DROP; '
                'INSERT INTO samurai_prova_escrita VALUES (1); COMMIT;')
MARIA_STATE_SQL = 'SELECT @@read_only, @@innodb_read_only'
# Gravação fora do binlog que se desfaz. A prova de escrita no volume é o O_TMPFILE do LinuxFilesystem.
MARIA_WRITE_SQL = ('SET SESSION sql_log_bin = 0; START TRANSACTION; '
                   'CREATE TEMPORARY TABLE mysql.samurai_prova_escrita (v INT) ENGINE=InnoDB; '
                   'INSERT INTO mysql.samurai_prova_escrita VALUES (1); ROLLBACK;')
STATE_QUERY_FAILED = 'the state query failed'
# Só a recusa de autenticação do próprio banco vira "não medido" (mensagens exatas do PostgreSQL e do
# MariaDB). Permissão negada no sistema de arquivos ou no serviço é falha, nunca "não medido".
AUTH_MARKERS = ('peer authentication failed', 'password authentication failed', 'access denied for user')


class UnitRejected(RuntimeError):
    pass


def engine_of(unit):
    match = DATABASE_UNIT.fullmatch(unit)
    return match.lastgroup if match else 'generic'


def safe_mount(mount):
    return (isinstance(mount, str) and 0 < len(mount) <= 255 and mount.startswith('/')
            and '..' not in mount.split('/') and not any(ord(c) < 32 or ord(c) == 127 for c in mount))


def volume_name(mount):
    """O banco pode guardar o estado no disco do sistema, que a cópia dos arquivos já trouxe."""
    return 'system disk' if mount == '/' else 'data volume'


def validate_units(units):
    """Lista fechada: só nomes de unidade e pontos de montagem, sem campo extra e sem repetição."""
    if not isinstance(units, list) or not 0 < len(units) <= MAX_UNITS:
        raise UnitRejected('Data unit list is missing or out of bounds')
    seen = set()
    checked = []
    for entry in units:
        if (not isinstance(entry, dict) or not {'unit', 'mount_points'} <= set(entry)
                or not set(entry) <= {'unit', 'mount_points', 'enablement', 'triggered_by'}):
            raise UnitRejected('Data unit entry must carry unit and mount_points, and nothing else')
        unit = entry['unit']
        if not isinstance(unit, str) or not UNIT_PATTERN.fullmatch(unit) or unit in seen:
            raise UnitRejected('Data unit name is invalid or repeated')
        mounts = entry['mount_points']
        if (not isinstance(mounts, list) or not 0 < len(mounts) <= MAX_MOUNTS
                or len(set(mounts)) != len(mounts) or not all(safe_mount(m) for m in mounts)):
            raise UnitRejected('Data unit mount points are missing, unsafe or repeated')
        enablement = entry.get('enablement', 'enabled')
        if enablement not in ENABLEMENTS:
            raise UnitRejected('Data unit origin enablement is invalid')
        triggers = entry.get('triggered_by', [])
        if (not isinstance(triggers, list) or len(triggers) > MAX_TRIGGERS
                or not all(isinstance(t, str) and TRIGGER_PATTERN.fullmatch(t) for t in triggers)):
            raise UnitRejected('Data unit triggers must be socket or timer units')
        seen.add(unit)
        checked.append({'unit': unit, 'mount_points': list(mounts), 'enablement': enablement,
                        'triggered_by': list(triggers), 'engine': engine_of(unit)})
    return checked


def parse_show(text):
    props = {}
    for line in text.splitlines():
        if '=' in line:
            key, value = line.split('=', 1)
            props[key] = value
    return props


def unit_properties(ports, unit):
    rc, out, _ = ports.run(['systemctl', 'show', unit, '--no-pager',
                            '--property=LoadState,ActiveState,SubState,ConditionResult,MainPID'])
    if rc:
        raise UnitRejected(f'{unit}: the unit state could not be observed')
    props = parse_show(out)
    if props.get('LoadState') == 'not-found':
        raise UnitRejected(f'{unit}: the unit is not installed on the image')
    return {'active': props.get('ActiveState', ''), 'sub': props.get('SubState', ''),
            'condition': props.get('ConditionResult', 'yes'), 'main_pid': props.get('MainPID', '0')}


def wait_for(ports, unit, done, seconds):
    deadline = ports.monotonic() + seconds
    while True:
        state = unit_properties(ports, unit)
        if done(state) or state['active'] == 'failed' or state['condition'] == 'no':
            return state
        if ports.monotonic() >= deadline:
            return state
        ports.sleep(POLL_SECONDS)


class UnitJournal:
    """Diário em /.samurai-consistency/units.json: o que foi iniciado, parado e em que estado."""

    def __init__(self, directory):
        self.directory = Path(directory)
        self.path = self.directory / 'units.json'

    def read(self):
        try:
            return json.loads(self.path.read_text())
        except FileNotFoundError:
            return {}

    def mark(self, unit, state):
        data = self.read()
        data[unit] = {'state': state, 'at': datetime.now(timezone.utc).isoformat()}
        fd, tmp = tempfile.mkstemp(dir=self.directory)
        try:
            with os.fdopen(fd, 'w') as stream:
                json.dump(data, stream)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)


def _row(entry, **extra):
    return dict(unit=entry['unit'], engine=entry['engine'], **extra)


def start_units(units, ports, journal):
    """Desbloqueia, habilita e inicia cada unidade; prova pelo ActiveState, nunca pelo rc do start."""
    for entry in units:
        for mount in entry['mount_points']:
            if ports.mount_state(mount) != 'writable':
                raise UnitRejected(f"{entry['unit']}: {volume_name(mount)} {mount} is not writable yet; "
                                   'the unit waits for the volume')
    rows = []
    for entry in units:
        unit = entry['unit']
        journal.mark(unit, 'starting')
        # A habilitação de 'enabled' só vem depois da prova (prove_units); aqui só sai da máscara.
        for name in [unit] + entry['triggered_by']:
            rc, _, _ = ports.run(['systemctl', 'unmask', name])
            if rc:
                raise UnitRejected(f'{name}: unmask was not confirmed')
        begun = ports.monotonic()
        ports.run(['systemctl', 'start', unit])  # espera a partida: o tempo dela conta no prazo da unidade
        state = wait_for(ports, unit, lambda s: s['active'] == 'active',
                         START_WAIT_SECONDS[entry['engine']] - (ports.monotonic() - begun))
        if state['condition'] == 'no':
            raise UnitRejected(f'{unit}: skipped by its start condition; it did not start')
        if state['active'] == 'failed':
            raise UnitRejected(f'{unit}: failed to start (state {state["sub"]})')
        if state['active'] != 'active':
            raise UnitRejected(f"{unit}: did not become active in time ({state['active']}/{state['sub']})")
        journal.mark(unit, 'running')
        rows.append(_row(entry, active_state=state['active'], sub_state=state['sub']))
    return rows


def _failure(rc, stderr, reason):
    """Sem acesso local ao banco a verificação sai como 'não medida'; o texto do erro não entra no resultado."""
    if rc == 127:
        return {'status': 'unmeasured', 'reason': 'the database client is not installed on this server'}
    if rc == 124:
        return {'status': 'failed', 'reason': 'the database did not answer in time'}
    text = (stderr or '').lower()
    if any(marker in text for marker in AUTH_MARKERS):
        return {'status': 'unmeasured', 'reason': 'local access to the database was refused'}
    return {'status': 'failed', 'reason': reason}


def listening_socket(ports, main_pid):
    """Socket local do processo principal da unidade: o padrão do cliente pode ser o de outro banco do host."""
    rc, out, _ = ports.run(['ss', '-xlHp'])
    for line in out.splitlines() if rc == 0 else ():
        fields = line.split()
        if f'pid={main_pid},' in line and len(fields) > 4 and fields[4].startswith('/') and 'mysqlx' not in fields[4]:
            return fields[4]
    return None


def _without_server_name(values, hostname):
    """Sem nome no arquivo, o binlog leva o nome do servidor, que muda no novo: compara a regra, não o nome."""
    folder, name = os.path.split(values.get('log_bin', ''))
    own = re.sub(r'^' + re.escape(hostname) + r'(?=\W|$)', '<server name>', name)
    return dict(values, log_bin=os.path.join(folder, own)) if own != name else values


def compare_settings(source, target):
    """Onde o banco guarda o estado em B contra o que foi medido em A. É o que os arquivos de A decidem."""
    if not source:
        return {'status': 'not measured', 'reason': 'the source inventory did not measure where this database keeps its state'}
    if not target.get('values'):
        return {'status': 'not measured', 'reason': 'the new server did not show where this database keeps its state'}
    before = _without_server_name(source['values'], source['hostname'])
    after = _without_server_name(target['values'], target['hostname'])
    compared = sorted(set(before) & set(after), key=lambda name: (name not in ('datadir', 'data_directory'), name))
    for name in compared:
        if before[name] != after[name]:
            return {'status': 'failed', 'reason': f'{name} is {after[name]} on the new server and was {before[name]} on '
                                                  'the source; the database did not start with the source configuration'}
    if not compared:
        return {'status': 'not measured', 'reason': 'the two servers did not measure the same places of this database'}
    return {'status': 'verified', 'compared': compared}


def _probe_postgresql(ports, access=None):
    where = ['-h', access['host'], '-p', access['port'], '-d', 'postgres'] if access else []
    client = ['runuser', '-u', (access or {}).get('user', 'postgres'), '--', 'psql']
    base = client + [*where, '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-c']
    rc, out, err = ports.run(base + [PG_STATE_SQL])
    if rc:
        # O runuser do RHEL 8 e 9 sai com 1 quando o psql não existe, igual a uma consulta que falhou.
        return _failure(127 if ports.run(client + ['--version'])[0] else rc, err, STATE_QUERY_FAILED)
    if out.strip() != 'f':
        return {'status': 'failed', 'reason': 'the database is in recovery or standby'}
    rc, _, err = ports.run(base + [PG_WRITE_SQL])
    if rc:
        return _failure(rc, err, 'the write transaction was not confirmed')
    return {'status': 'verified', 'read': True, 'write': 'transaction_committed',
            'trace': 'WAL and temporary table catalog'}


def _probe_mariadb(ports, access=None):
    options = ['--protocol=socket', *([f"--socket={access['socket']}"] if access else []), '-N', '-B', '-e']
    client = ['mariadb']
    rc, out, err = ports.run(client + options + [MARIA_STATE_SQL])
    if rc == 127:
        client = ['mysql']
        rc, out, err = ports.run(client + options + [MARIA_STATE_SQL])
    if rc:
        return _failure(rc, err, STATE_QUERY_FAILED)
    if out.split() != ['0', '0']:
        return {'status': 'failed', 'reason': 'the database is read only'}
    rc, _, err = ports.run(client + options + [MARIA_WRITE_SQL])
    if rc:
        return _failure(rc, err, 'the write outside the binary log was not confirmed')
    return {'status': 'verified', 'read': True, 'write': 'rolled_back_outside_binlog', 'read_only': False}


def _probe_generic(unit, ports):
    first = unit_properties(ports, unit)
    deadline = ports.monotonic() + SETTLE_SECONDS
    while ports.monotonic() < deadline:
        ports.sleep(1)
        current = unit_properties(ports, unit)
        if current['active'] != 'active' or current['main_pid'] != first['main_pid']:
            return {'status': 'failed', 'reason': 'the unit stopped or changed process within 10 s'}
    return {'status': 'verified', 'settled_seconds': SETTLE_SECONDS}


def _own_access(ports, main_pid):
    socket = listening_socket(ports, main_pid)
    return socket and {'socket': socket, 'host': os.path.dirname(socket), 'port': socket.rsplit('.', 1)[-1]}


def _probe_database(entry, ports, main_pid, access=None):
    """``access`` é como o coletor chegou a este banco no servidor novo; sem ele, o socket sai do processo da unidade."""
    probe = {'postgresql': _probe_postgresql, 'mariadb': _probe_mariadb}[entry['engine']]
    if access is None and entry['unit'] not in DEFAULT_SOCKET_UNITS:
        access = _own_access(ports, main_pid)
        if access is None:
            return {'status': 'unmeasured', 'reason': 'the local socket of this unit was not found'}
    proof = probe(ports, access)
    if proof.get('reason') != STATE_QUERY_FAILED:
        return proof
    access = access or _own_access(ports, main_pid)
    if access is None:
        return proof
    # Com BindPaths= ou PrivateTmp= o socket só existe no namespace da unidade: vai pela raiz do processo do banco.
    root = f'/proc/{main_pid}/root'
    return probe(ports, dict(access, **{key: root + access[key] for key in ('socket', 'host') if key in access}))


def prove_units(units, ports, source_settings=None, target_units=None):
    """``source_settings`` é o que A usava, por unidade; ``target_units`` é a medida de B, pelo mesmo coletor.

    Sem medida de A para a unidade, a prova é a de antes; o resultado só diz que a configuração não foi comparada.
    """
    rows = []
    for entry in units:
        unit = entry['unit']
        state = unit_properties(ports, unit)
        source = (source_settings or {}).get(unit)
        target = (((target_units or {}).get(unit) or {}).get('settings') or {}) if source else {}
        placement = (compare_settings(source, target)
                     if source_settings is not None and entry['engine'] != 'generic' else None)
        volumes = []
        for mount in entry['mount_points']:
            if ports.mount_state(mount) != 'writable':
                volumes.append({'mount': mount, 'status': 'failed'})
                continue
            try:
                ports.confirm_writable(mount)
            except OSError:
                volumes.append({'mount': mount, 'status': 'failed'})
                continue
            volumes.append({'mount': mount, 'status': 'verified'})
        if state['active'] != 'active':
            proof = {'status': 'failed', 'reason': 'the unit is not active'}
        elif placement and placement['status'] == 'failed':
            # Antes da gravação de prova: banco no lugar errado não recebe nem a transação de teste.
            proof = {'status': 'failed', 'reason': placement['reason']}
        elif entry['engine'] == 'generic':
            proof = _probe_generic(unit, ports)
        else:
            proof = _probe_database(entry, ports, state['main_pid'], target.get('access'))
        if source and placement and placement['status'] == 'not measured' and proof['status'] == 'verified':
            proof = {'status': 'unmeasured', 'reason': placement['reason']}
        # Volume sem escrita é falha mesmo quando o banco não pôde ser consultado.
        closed = [v['mount'] for v in volumes if v['status'] != 'verified']
        if closed and proof['status'] != 'failed':
            proof = {'status': 'failed', 'reason': f'the {volume_name(closed[0])} is not writable'}
        enabled = None
        if proof['status'] in ('verified', 'unmeasured') and entry['enablement'] == 'enabled':
            # Depois da prova: a origem tinha a unidade habilitada, então ela volta habilitada em B (reboot).
            rc, _, _ = ports.run(['systemctl', 'enable', unit])
            # O modelo mariadb@ do RHEL 9 declara um apelido que a instância não pode ter: o enable habilita e sai com 1.
            enabled = rc == 0 or ports.run(['systemctl', 'is-enabled', unit])[1].strip() == 'enabled'
            if not enabled:
                proof = {'status': 'failed', 'reason': 'the unit could not be enabled for the next boot'}
        rows.append(_row(entry, active_state=state['active'], volumes=volumes, database=proof,
                         enablement=entry['enablement'], enabled=enabled,
                         **({'configuration': placement} if placement else {})))
    statuses = {row['database']['status'] for row in rows}
    if 'failed' in statuses:
        state_name = 'UNITS_FAILED'
    elif 'unmeasured' in statuses:
        state_name = 'UNITS_UNMEASURED'
    else:
        state_name = 'UNITS_VERIFIED'
    return state_name, rows


def stop_units(units, ports, journal):
    """Para na ordem inversa, confirma a parada e devolve a unidade ao estado mascarado da imagem."""
    rows = []
    for entry in reversed(units):
        unit = entry['unit']
        journal.mark(unit, 'stopping')
        # Gatilhos param antes da unidade (senão ela sobe de novo) e voltam à máscara da imagem.
        for name in entry['triggered_by']:
            ports.run(['systemctl', 'stop', name])
        begun = ports.monotonic()
        ports.run(['systemctl', 'stop', unit])
        state = wait_for(ports, unit, lambda s: s['active'] in ('inactive', 'failed'),
                         STOP_WAIT_SECONDS - (ports.monotonic() - begun))
        if state['active'] not in ('inactive', 'failed'):
            raise UnitRejected(f"{unit}: did not stop in time ({state['active']})")
        for name in [unit] + entry['triggered_by']:
            rc, _, _ = ports.run(['systemctl', 'mask', name])
            if rc:
                raise UnitRejected(f'{name}: the mask was not confirmed after the stop')
        journal.mark(unit, 'stopped')
        rows.append(_row(entry, active_state=state['active']))
    rows.reverse()
    return rows
