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
UNIT_PATTERN = re.compile(r'[a-z0-9][a-z0-9@._-]{0,95}\.service')
DATABASE_ENGINES = {
    'postgresql.service': 'postgresql',
    'mariadb.service': 'mariadb',
    'mysqld.service': 'mariadb',
    'mysql.service': 'mariadb',
}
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
AUTH_MARKERS = ('peer authentication failed', 'password authentication failed', 'access denied',
                'permission denied', 'authentication')


class UnitRejected(RuntimeError):
    pass


def safe_mount(mount):
    return (isinstance(mount, str) and 0 < len(mount) <= 255 and mount.startswith('/') and mount != '/'
            and '..' not in mount.split('/') and not any(ord(c) < 32 or ord(c) == 127 for c in mount))


def validate_units(units):
    """Lista fechada: só nomes de unidade e pontos de montagem, sem campo extra e sem repetição."""
    if not isinstance(units, list) or not 0 < len(units) <= MAX_UNITS:
        raise UnitRejected('Data unit list is missing or out of bounds')
    seen = set()
    checked = []
    for entry in units:
        if not isinstance(entry, dict) or set(entry) != {'unit', 'mount_points'}:
            raise UnitRejected('Data unit entry must carry only unit and mount_points')
        unit = entry['unit']
        if not isinstance(unit, str) or not UNIT_PATTERN.fullmatch(unit) or unit in seen:
            raise UnitRejected('Data unit name is invalid or repeated')
        mounts = entry['mount_points']
        if (not isinstance(mounts, list) or not 0 < len(mounts) <= MAX_MOUNTS
                or len(set(mounts)) != len(mounts) or not all(safe_mount(m) for m in mounts)):
            raise UnitRejected('Data unit mount points are missing, unsafe or repeated')
        seen.add(unit)
        checked.append({'unit': unit, 'mount_points': list(mounts),
                        'engine': DATABASE_ENGINES.get(unit, 'generic')})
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
                raise UnitRejected(f"{entry['unit']}: data volume {mount} is not writable yet; "
                                   'the unit waits for the volume')
    rows = []
    for entry in units:
        unit = entry['unit']
        journal.mark(unit, 'starting')
        for argv in (['systemctl', 'unmask', unit], ['systemctl', 'enable', unit]):
            rc, _, _ = ports.run(argv)
            if rc:
                raise UnitRejected(f'{unit}: {argv[1]} was not confirmed')
        ports.run(['systemctl', 'start', unit])
        state = wait_for(ports, unit, lambda s: s['active'] == 'active', START_WAIT_SECONDS[entry['engine']])
        if state['condition'] == 'no':
            raise UnitRejected(f'{unit}: skipped by its start condition; it did not start')
        if state['active'] == 'failed':
            raise UnitRejected(f'{unit}: failed to start (state {state["sub"]})')
        if state['active'] != 'active':
            raise UnitRejected(f"{unit}: did not become active in time ({state['active']}/{state['sub']})")
        journal.mark(unit, 'running')
        rows.append(_row(entry, active_state=state['active'], sub_state=state['sub']))
    return rows


def _failure(stderr, reason):
    """Sem acesso local ao banco a verificação sai como 'não medida'; o texto do erro não entra no resultado."""
    text = (stderr or '').lower()
    if any(marker in text for marker in AUTH_MARKERS):
        return {'status': 'unmeasured', 'reason': 'local access to the database was refused'}
    return {'status': 'failed', 'reason': reason}


def _probe_postgresql(ports):
    base = ['runuser', '-u', 'postgres', '--', 'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-c']
    rc, out, err = ports.run(base + [PG_STATE_SQL])
    if rc:
        return _failure(err, 'the state query failed')
    if out.strip() != 'f':
        return {'status': 'failed', 'reason': 'the database is in recovery or standby'}
    rc, _, err = ports.run(base + [PG_WRITE_SQL])
    if rc:
        return _failure(err, 'the write transaction was not confirmed')
    return {'status': 'verified', 'read': True, 'write': 'transaction_committed',
            'trace': 'WAL and temporary table catalog'}


def _probe_mariadb(ports):
    client = ['mariadb']
    rc, out, err = ports.run(client + ['--protocol=socket', '-N', '-B', '-e', MARIA_STATE_SQL])
    if rc == 127:
        client = ['mysql']
        rc, out, err = ports.run(client + ['--protocol=socket', '-N', '-B', '-e', MARIA_STATE_SQL])
    if rc:
        return _failure(err, 'the state query failed')
    if out.split() != ['0', '0']:
        return {'status': 'failed', 'reason': 'the database is read only'}
    rc, _, err = ports.run(client + ['--protocol=socket', '-N', '-B', '-e', MARIA_WRITE_SQL])
    if rc:
        return _failure(err, 'the write outside the binary log was not confirmed')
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


def prove_units(units, ports):
    rows = []
    for entry in units:
        unit = entry['unit']
        state = unit_properties(ports, unit)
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
        elif entry['engine'] == 'postgresql':
            proof = _probe_postgresql(ports)
        elif entry['engine'] == 'mariadb':
            proof = _probe_mariadb(ports)
        else:
            proof = _probe_generic(unit, ports)
        if any(v['status'] != 'verified' for v in volumes) and proof['status'] == 'verified':
            proof = {'status': 'failed', 'reason': 'the data volume is not writable'}
        rows.append(_row(entry, active_state=state['active'], volumes=volumes, database=proof))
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
        ports.run(['systemctl', 'stop', unit])
        state = wait_for(ports, unit, lambda s: s['active'] in ('inactive', 'failed'), STOP_WAIT_SECONDS)
        if state['active'] not in ('inactive', 'failed'):
            raise UnitRejected(f"{unit}: did not stop in time ({state['active']})")
        rc, _, _ = ports.run(['systemctl', 'mask', unit])
        if rc:
            raise UnitRejected(f'{unit}: the mask was not confirmed after the stop')
        journal.mark(unit, 'stopped')
        rows.append(_row(entry, active_state=state['active']))
    rows.reverse()
    return rows
