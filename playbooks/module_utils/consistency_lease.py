"""RHEL filesystem fencing with a durable, generation-scoped host journal."""
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path


class FenceRejected(RuntimeError):
    #: 'RELEASED' quando o próprio host devolveu a escrita à origem antes de recusar.
    source_state = None


CANDIDATE_RECEIPT_STATE = 'CANDIDATE_READ_ONLY'
CANDIDATE_STOPPED_STATE = 'CANDIDATE_STOPPED'


def _receipt_digest(**observation):
    encoded = json.dumps(observation, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(encoded.encode()).hexdigest()


def candidate_receipt_digest(observation_id, job_id, state=CANDIDATE_RECEIPT_STATE):
    """Digest do recibo do bloqueio da candidata, na mesma forma usada pelo coordenador do engine."""
    return _receipt_digest(observation_id=observation_id, job_id=job_id, state=state)


def candidate_stopped_digest(observation_id, instance_id, observed_at, state=CANDIDATE_STOPPED_STATE):
    """Digest da prova de que a AWS parou a candidata, na mesma forma do recibo de somente leitura."""
    return _receipt_digest(observation_id=observation_id, instance_id=instance_id, observed_at=observed_at, state=state)


def verify_candidate_readonly_receipt(receipt):
    """A origem só volta a gravar com a prova de que B está somente leitura.

    Sem recibo, com campos extras ou faltando, ou com digest que não confere com a observação: recusa.
    """
    if not isinstance(receipt, dict) or set(receipt) != {'observation_id', 'job_id', 'state', 'digest'}:
        raise FenceRejected('Candidate read-only receipt is missing or malformed')
    observation_id, job_id = receipt['observation_id'], receipt['job_id']
    if (not isinstance(observation_id, str) or not observation_id.strip() or len(observation_id) > 128
            or type(job_id) is not int or job_id <= 0 or receipt['state'] != CANDIDATE_RECEIPT_STATE
            or receipt['digest'] != candidate_receipt_digest(observation_id, job_id)):
        raise FenceRejected('Candidate read-only receipt does not match its observation')


def verify_candidate_stopped_receipt(receipt, *, source_instance_id, candidate_instance_id):
    """A origem também volta a gravar com a prova de que a AWS parou B: instância parada não grava.

    ``source_instance_id`` é a instância deste host, conferida pelo módulo antes da cerca. ``candidate_instance_id``
    é a candidata registrada na execução; o recibo vem da leitura da AWS, e os dois têm de dizer a mesma instância.
    Recibo com campos extras ou faltando, ou com digest que não confere com a observação: recusa.
    """
    if (not isinstance(receipt, dict)
            or set(receipt) != {'observation_id', 'instance_id', 'state', 'observed_at', 'digest'}):
        raise FenceRejected('Candidate stop receipt is missing or malformed')
    observed = {key: receipt[key] for key in ('observation_id', 'instance_id', 'observed_at')}
    if (any(not isinstance(value, str) or not value.strip() or len(value) > 128 for value in observed.values())
            or receipt['state'] != CANDIDATE_STOPPED_STATE
            or receipt['digest'] != candidate_stopped_digest(**observed)):
        raise FenceRejected('Candidate stop receipt does not match its observation')
    if (not re.fullmatch(r'i-[0-9a-z]+', receipt['instance_id']) or receipt['instance_id'] != candidate_instance_id
            or not source_instance_id or candidate_instance_id == source_instance_id):
        raise FenceRejected('Candidate stop receipt does not name the candidate instance of this execution')


def verify_candidate_receipt(parameters, *, source_instance_id):
    """Uma prova, e só uma, de que B não grava: somente leitura no próprio host, ou instância parada na AWS."""
    parameters = parameters if isinstance(parameters, dict) else {}
    readonly = parameters.get('candidate_readonly_receipt')
    stopped = parameters.get('candidate_stopped_receipt')
    if (readonly is None) == (stopped is None):
        raise FenceRejected('Source restore requires exactly one candidate receipt')
    if stopped is None:
        verify_candidate_readonly_receipt(readonly)
    else:
        verify_candidate_stopped_receipt(stopped, source_instance_id=source_instance_id,
                                         candidate_instance_id=parameters.get('candidate_instance_id'))


class FilesystemFence:
    """``services`` só existe quando a troca copia o disco do sistema: ele não congela, então quem grava nele para."""

    def __init__(self, *, store, filesystem, boot_id, lister=None, services=None):
        self.store = store
        self.filesystem = filesystem
        self.boot_id = boot_id
        self.lister = lister
        self.services = services

    def execute(self, command):
        scope = command['scope']
        action = scope['action']
        mounts = sorted(command['parameters']['volumes'], key=lambda v: (v.get('stable_id', ''), v['mount_point']))
        if mounts or self.services is None:
            self.filesystem.validate(mounts)
        if action == 'measure_reference':
            return self.measure_reference(scope, mounts)
        if action == 'deactivate_candidate':
            return self.deactivate_candidate(scope, mounts)
        if action == 'restore_source':
            return self.restore_source(scope, mounts, command.get('parameters'))
        if action == 'inspect_candidate':
            if not all(self.filesystem.is_readonly(v['mount_point']) for v in mounts):
                raise FenceRejected('Candidate data filesystem is writable before commit')
            return dict(scope=scope, boot_id=self.boot_id, state='CANDIDATE_READ_ONLY', frozen=[],
                        acquired_at=datetime.now(timezone.utc).isoformat())
        record = self.store.read()
        if action == 'inspect_outcome' and record is None:
            for volume in mounts:
                self.filesystem.confirm_writable(volume['mount_point'])
            return dict(scope=scope, boot_id=self.boot_id, state='NO_FENCE', frozen=[],
                        acquired_at=None, protection=None)
        if record and record['scope']['plan_digest'] == scope['plan_digest'] and record.get('volumes') != mounts:
            raise FenceRejected('Source fence volume manifest changed')
        if record and record['scope']['organization_id'] != scope['organization_id']:
            raise FenceRejected('Foreign organization owns the source fence')
        if (action == 'inspect_outcome' and record and record['state'] == 'CANDIDATE_WRITABLE'
                and record['scope']['generation'] > scope['generation']
                and record['scope'].get('action') == 'activate_candidate'
                and record['scope'].get('source_instance_id') == scope.get('source_instance_id')
                and scope.get('source_instance_id')
                and record['scope']['plan_digest'] != scope['plan_digest']
                and record.get('volumes') == mounts):
            for volume in mounts:
                self.filesystem.confirm_writable(volume['mount_point'])
            return dict(scope=scope, boot_id=self.boot_id, state='NO_FENCE', frozen=[],
                        acquired_at=None, protection=None)
        if record and record['scope']['generation'] > scope['generation']:
            raise FenceRejected('Stale fence generation')
        if record and record['scope']['plan_digest'] != scope['plan_digest']:
            if record['state'] not in ('RELEASED', 'CANDIDATE_WRITABLE'):
                raise FenceRejected('Another plan owns an unreleased source fence')
        if action == 'activate_candidate':
            if record and record['state'] not in ('CANDIDATE_WRITABLE', 'ACTIVATING'):
                raise FenceRejected('Candidate activation cannot release a source fence')
            record = dict(scope=scope, boot_id=self.boot_id, state='ACTIVATING', frozen=[],
                          volumes=mounts, acquired_at=datetime.now(timezone.utc).isoformat())
            self.store.write(record)
            for volume in mounts:
                self.filesystem.make_writable(volume['mount_point'])
                self.filesystem.confirm_writable(volume['mount_point'])
            record['fstab_receipt'] = self.filesystem.boot.activate(mounts)
            if self.services is not None:
                record['services_here'] = self.services.activate()
            record['state'] = 'CANDIDATE_WRITABLE'
            self.store.write(record)
            return self.evidence(record)
        if action == 'inspect_outcome':
            if record['scope']['generation'] != scope['generation']:
                raise FenceRejected('Outcome belongs to another fence generation')
            if record['state'] == 'RELEASED':
                for volume in mounts:
                    self.filesystem.confirm_writable(volume['mount_point'])
                return self.evidence(record)
            if record['state'] in ('ACQUIRING', 'UNCERTAIN', 'RELEASING'):
                try:
                    for volume in mounts:
                        self.filesystem.confirm_writable(volume['mount_point'])
                    self._start_services(record)
                except Exception:
                    # A writable check that fails means ownership may still
                    # exist; the normal inspect path keeps the refusal.
                    pass
                else:
                    return dict(scope=scope, boot_id=self.boot_id, state='NO_FENCE',
                                frozen=[], acquired_at=None, protection=None)
            action = 'inspect'
        if action == 'acquire':
            return self.acquire(command, record, mounts)
        if not record or record['scope']['generation'] != scope['generation']:
            raise FenceRejected('No matching fence generation')
        if record['scope']['plan_digest'] != scope['plan_digest']:
            raise FenceRejected('Source fence plan mismatch')
        boot_readonly = False
        if record['boot_id'] != self.boot_id:
            boot_readonly = (self.filesystem.boot.verify(mounts)
                             and all(self.filesystem.is_readonly(v['mount_point']) for v in mounts))
            if not boot_readonly:
                raise FenceRejected('Host reboot invalidated the observed fence')
            if action != 'release_abort':
                record['boot_id'] = self.boot_id
                record['protection'] = 'boot_read_only'
                self.store.write(record)
        if action == 'release_abort':
            if record['state'] == 'TRANSFERRED':
                raise FenceRejected('Committed source must not resume writing')
            return self.release(record, mounts, boot_readonly=boot_readonly)
        if action not in ('inspect', 'transfer') or record['state'] not in ('HELD', 'TRANSFERRED'):
            raise FenceRejected('Source fence is not held')
        if not self.filesystem.boot.verify(mounts):
            raise FenceRejected('Persistent source boot fence was lost')
        if record.get('protection') == 'boot_read_only':
            if not self.filesystem.boot.verify(mounts) or not all(self.filesystem.is_readonly(v['mount_point']) for v in mounts):
                raise FenceRejected('Persistent source boot fence was lost')
        for volume in (() if boot_readonly or record.get('protection') == 'boot_read_only' else mounts):
            if self.filesystem.freeze(volume['mount_point']):
                self._refuse_lost_fence(record)
        self._prove_services_stopped(record, untouched=action == 'transfer' and record['state'] == 'HELD')
        if action == 'transfer':
            record['state'] = 'TRANSFERRED'
            self.store.write(record)
        return self.evidence(record)

    def _start_services(self, record):
        if record.get('services') is not None:
            self.services.start(record['services'])

    def _prove_services_stopped(self, record, untouched=False):
        """Na passagem para B, prova também que nenhum arquivo da cópia mudou desde a parada."""
        if record.get('services') is None:
            return
        try:
            (self.services.verify_untouched if untouched else self.services.verify)(record['services'])
        except RuntimeError as lost:
            self._refuse_lost_fence(record, str(lost))

    def measure_reference(self, scope, mounts):
        """Lê o conteúdo da origem sob a cerca HELD, sem regravar o journal numa medição normal.

        Repete as checagens do inspect, mas recusa boot trocado em vez de adotá-lo: a
        adoção do inspect regrava o journal. A cerca é provada antes e depois da leitura.
        Se ela cai nessa janela, grava UNCERTAIN e recusa, como o inspect faz: o estado
        precisa registrar a queda, senão a próxima ação leria a cerca como íntegra.
        """
        record = self.store.read()
        if not record or record['scope']['generation'] != scope['generation']:
            raise FenceRejected('No matching fence generation')
        if record['scope']['organization_id'] != scope['organization_id']:
            raise FenceRejected('Foreign organization owns the source fence')
        if record['scope']['plan_digest'] != scope['plan_digest']:
            raise FenceRejected('Source fence plan mismatch')
        if record.get('volumes') != mounts:
            raise FenceRejected('Source fence volume manifest changed')
        if record['state'] != 'HELD':
            raise FenceRejected('Source fence is not held')
        if record['boot_id'] != self.boot_id:
            raise FenceRejected('Host reboot invalidated the observed fence')
        if not self.filesystem.boot.verify(mounts):
            raise FenceRejected('Persistent source boot fence was lost')
        if record.get('protection') == 'boot_read_only' and not all(
                self.filesystem.is_readonly(v['mount_point']) for v in mounts):
            raise FenceRejected('Persistent source boot fence was lost')
        self._prove_still_held(record, mounts)
        measured_at = datetime.now(timezone.utc).isoformat()
        volumes = []
        for volume in mounts:
            listing = self._list_volume(volume['mount_point'])
            volumes.append(dict(listing, stable_id=volume['stable_id'], mount_point=volume['mount_point']))
        self._prove_still_held(record, mounts)
        result = self.evidence(record)
        result['evidence'] = {'measured_at': measured_at, 'volumes': volumes}
        return result

    def deactivate_candidate(self, scope, mounts):
        """Candidata B para de gravar (remount ro + fstab ro). Primeiro passo do rollback pós-commit.

        Idempotente: relido com a candidata já somente leitura, confirma e devolve a mesma evidência.
        B que nunca foi ativada, ou cuja ativação parou no meio, é bloqueada do mesmo jeito: o diário gravado
        aqui faz uma ativação atrasada ser recusada, e o recibo prova que só A pode voltar a gravar.
        """
        record = self.store.read()
        if record is None:
            record = dict(scope=scope, state='ACTIVATING', frozen=[], volumes=mounts,
                          acquired_at=datetime.now(timezone.utc).isoformat())
        if record['scope']['generation'] != scope['generation']:
            raise FenceRejected('No matching candidate generation')
        if record['scope']['organization_id'] != scope['organization_id']:
            raise FenceRejected('Foreign organization owns the candidate fence')
        if record['scope']['plan_digest'] != scope['plan_digest']:
            raise FenceRejected('Candidate plan mismatch')
        if record.get('volumes') != mounts:
            raise FenceRejected('Candidate volume manifest changed')
        if record['state'] == 'CANDIDATE_READ_ONLY':
            if (not self.filesystem.boot.verify(mounts)
                    or not all(self.filesystem.is_readonly(v['mount_point']) for v in mounts)):
                raise FenceRejected('Candidate read-only state no longer holds')
            if record.get('services') is not None:
                self.services.verify(record['services'])
            return self.evidence(record)
        if record['state'] not in ('CANDIDATE_WRITABLE', 'ACTIVATING'):
            raise FenceRejected('Candidate is not writable; there is no write authority to block')
        # B reiniciada sobe gravável pelo fstab: o bloqueio é o mesmo, e a prova dele vem logo abaixo.
        record['boot_id'] = self.boot_id
        if self.services is not None:
            self._stop_services(record, patient=False)
        self.filesystem.boot.protect(mounts, self.filesystem.boot.capture(mounts))
        for volume in mounts:
            self.filesystem.make_readonly(volume['mount_point'])
        if (not self.filesystem.boot.verify(mounts)
                or not all(self.filesystem.is_readonly(v['mount_point']) for v in mounts)):
            raise FenceRejected('Candidate read-only fence was not confirmed')
        record['state'] = 'CANDIDATE_READ_ONLY'
        record['scope'] = scope
        self.store.write(record)
        return self.evidence(record)

    def _stop_services(self, record, patient=True):
        """Cada passo da parada vai para o diário antes de acontecer: a volta parte dele."""
        def save(stopped):
            record['services'] = stopped
            self.store.write(record)

        self.services.stop(save, patient)

    def restore_source(self, scope, mounts, parameters=None):
        """Devolve a escrita à origem (fstab rw + thaw) depois da confirmação da troca.

        Ação distinta do release_abort, que continua recusando TRANSFERRED. Exige no próprio comando a prova de
        que B não grava (bloqueio no host ou parada na AWS): sem ela, a origem não volta a gravar. Com ela, vale
        também para a passagem que falhou antes de chegar aqui (HELD) e para a cerca que caiu depois da transferência.
        """
        verify_candidate_receipt(parameters, source_instance_id=scope.get('source_instance_id'))
        record = self.store.read()
        if not record or record['scope']['generation'] != scope['generation']:
            raise FenceRejected('No matching fence generation')
        if record['scope']['organization_id'] != scope['organization_id']:
            raise FenceRejected('Foreign organization owns the source fence')
        if record['scope']['plan_digest'] != scope['plan_digest']:
            raise FenceRejected('Source fence plan mismatch')
        if record.get('volumes') != mounts:
            raise FenceRejected('Source fence volume manifest changed')
        if record['state'] == 'RELEASED':
            for volume in mounts:
                self.filesystem.confirm_writable(volume['mount_point'])
            return self.evidence(record)
        if (record['state'] not in ('HELD', 'TRANSFERRED', 'RELEASING')
                and not (record['state'] == 'UNCERTAIN' and record.get('lost_after_transfer') is True)):
            raise FenceRejected('Source fence has no confirmed ownership; rollback cannot restore its writes')
        if record['boot_id'] != self.boot_id:
            # A reiniciada volta somente leitura pelo fstab da cerca; sem essa prova ela pode ter gravado, e recusa.
            if not self._boot_read_only_holds(mounts):
                raise FenceRejected('Host reboot invalidated the transferred source fence')
            record.update(boot_id=self.boot_id, protection='boot_read_only')
        # RELEASING é retomada de uma tentativa interrompida: o fluxo abaixo é idempotente.
        record['state'] = 'RELEASING'
        self.store.write(record)
        # Mesma regra do release: com boot somente leitura não há congelamento a desfazer, é remount rw.
        if record.get('protection') == 'boot_read_only':
            for volume in mounts:
                self.filesystem.make_writable(volume['mount_point'])
        else:
            for mount in record['frozen']:
                self.filesystem.thaw(mount)
        for volume in mounts:
            self.filesystem.confirm_writable(volume['mount_point'])
        self.filesystem.boot.restore(record['boot_entries'])
        self._start_services(record)
        record['state'] = 'RELEASED'
        record['scope'] = scope
        self.store.write(record)
        return self.evidence(record)

    def _boot_read_only_holds(self, mounts):
        return self.filesystem.boot.verify(mounts) and all(
            self.filesystem.is_readonly(v['mount_point']) for v in mounts)

    def _prove_still_held(self, record, mounts):
        self._prove_services_stopped(record)
        if record.get('protection') == 'boot_read_only':
            # Sem re-freeze, a prova da cerca é o boot e o RO; repetida depois da leitura.
            if not self._boot_read_only_holds(mounts):
                raise FenceRejected('Persistent source boot fence was lost')
            return
        for volume in mounts:
            if self.filesystem.freeze(volume['mount_point']):
                self._refuse_lost_fence(record)

    def _refuse_lost_fence(self, record, why='Source fence was lost'):
        """A cerca caiu por fora e a prova acabou de congelar de novo, ou um serviço parado voltou a gravar.

        Antes da transferência nada saiu de A: devolve a escrita e recusa, sem deixar volume congelado. O diário
        passa por RELEASING, que o release_abort seguinte termina se a devolução for interrompida.
        Depois da transferência B pode estar gravando: A continua parada, e só o rollback com a prova de que B
        não grava a devolve.
        """
        if record['state'] != 'HELD':
            record.update(state='UNCERTAIN', lost_after_transfer=True)
            self.store.write(record)
            raise FenceRejected('%s; refusing continuity proof' % why)
        record['state'] = 'RELEASING'
        self.store.write(record)
        self._compensate_owned(record)
        record.update(state='RELEASED', frozen=[])
        self.store.write(record)
        lost = FenceRejected('%s; refusing continuity proof. The source server is writing '
                             'again. Roll back, then start the replacement again' % why)
        lost.source_state = 'RELEASED'
        raise lost

    def _list_volume(self, mount):
        if self.lister is not None:
            return self.lister(mount)
        # Import tardio: no host o módulo chega como ansible.module_utils; nos testes, o listador é injetado.
        from ansible.module_utils.file_listing import list_volume
        return list_volume(mount)

    def acquire(self, command, record, mounts):
        if record and record['state'] in ('HELD', 'TRANSFERRED'):
            inspection = dict(command, scope=dict(command['scope'], action='inspect'))
            return self.execute(inspection)
        if record and record['state'] not in ('RELEASED', 'CANDIDATE_WRITABLE'):
            raise FenceRejected('Uncertain acquisition requires explicit recovery')
        record = dict(scope=command['scope'], boot_id=self.boot_id, state='ACQUIRING', frozen=[], volumes=mounts,
                      acquired_at=datetime.now(timezone.utc).isoformat(), protection='filesystem_freeze',
                      boot_entries=self.filesystem.boot.capture(mounts))
        self.store.write(record)
        uncertain_io = False
        try:
            if self.services is not None:
                self._stop_services(record)
            self.filesystem.boot.protect(mounts, record['boot_entries'])
            if not self.filesystem.boot.verify(mounts):
                raise FenceRejected('Source read-only boot fence was not persisted')
            for volume in mounts:
                mount = volume['mount_point']
                uncertain_io = True
                if not self.filesystem.freeze(mount):
                    raise FenceRejected('Filesystem already frozen without confirmed ownership')
                record['frozen'].append(mount)
                uncertain_io = False
                self.store.write(record)
        except Exception:
            record['state'] = 'UNCERTAIN'
            try:
                self._compensate_owned(record)
                if not uncertain_io:
                    record['state'] = 'RELEASED'
                    record['frozen'] = []
            finally:
                self.store.write(record)
            raise
        record['state'] = 'HELD'
        self.store.write(record)
        return self.evidence(record)

    def _compensate_owned(self, record):
        errors = []
        for mount in record['frozen']:
            try:
                self.filesystem.thaw(mount)
                self.filesystem.confirm_writable(mount)
            except Exception as exc:
                errors.append(exc)
        try:
            self.filesystem.boot.restore(record['boot_entries'])
        except Exception as exc:
            errors.append(exc)
        if errors:
            raise FenceRejected('Source recovery did not confirm every owned filesystem') from errors[0]
        self._start_services(record)

    def release(self, record, mounts, boot_readonly=False):
        if record['state'] == 'RELEASED':
            return self.evidence(record)
        if record['state'] not in ('HELD', 'RELEASING'):
            raise FenceRejected('Uncertain acquisition cannot be thawed automatically')
        record['state'] = 'RELEASING'
        self.store.write(record)
        for mount in record['frozen']:
            if boot_readonly or record.get('protection') == 'boot_read_only':
                self.filesystem.make_writable(mount)
            else:
                self.filesystem.thaw(mount)
        for volume in mounts:
            self.filesystem.confirm_writable(volume['mount_point'])
        self.filesystem.boot.restore(record['boot_entries'])
        self._start_services(record)
        record['state'] = 'RELEASED'
        self.store.write(record)
        return self.evidence(record)

    def evidence(self, record):
        result = {key: record[key] for key in ('scope', 'boot_id', 'state', 'frozen', 'acquired_at')}
        result['protection'] = record.get('protection')
        # Só fs_mntops, fs_freq e fs_passno por UUID: a origem mostra as opções que o candidato precisa.
        source_fstab = getattr(getattr(self.filesystem, 'boot', None), 'source_fstab', None)
        if source_fstab is not None and isinstance(record.get('boot_entries'), dict):
            result['source_fstab'] = source_fstab(record['boot_entries'], record.get('volumes') or [])
        if record.get('fstab_receipt') is not None:
            result['fstab_receipt'] = record['fstab_receipt']
        for name in ('services', 'services_here'):
            if record.get(name) is not None:
                result[name] = record[name]
        return result


class Journal:
    def __init__(self, directory='/.samurai-consistency'):
        self.mutations = 0
        self.directory = Path(directory)
        existed = self.directory.exists()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not existed:
            self.mutations += 1
        info = self.directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
                or info.st_dev != os.stat('/').st_dev):
            raise FenceRejected('Unsafe fence journal directory')
        self.path = self.directory / 'source.json'

    def lock(self):
        existed = (self.directory / 'lock').exists()
        fd = os.open(self.directory / 'lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        if not existed:
            self.mutations += 1
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    def read(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        with os.fdopen(fd) as stream:
            return json.load(stream)

    def write(self, record):
        fd, path = tempfile.mkstemp(dir=self.directory)
        try:
            with os.fdopen(fd, 'w') as stream:
                json.dump(record, stream)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(path, self.path)
            self.mutations += 1
            directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            if os.path.exists(path):
                os.unlink(path)


class LinuxFilesystem:
    def __init__(self, observe, make_writable=None, boot=None, make_readonly=None):
        self.observe = observe
        self.make_writable = make_writable
        self.make_readonly = make_readonly
        self.mutations = 0
        self.devices = {}
        self.boot = boot

    def validate(self, volumes):
        if not volumes:
            raise FenceRejected('No required filesystem to fence')
        observed = self.observe()
        seen = set()
        root_device = os.stat('/').st_dev
        for volume in volumes:
            mount = volume.get('mount_point') if isinstance(volume, dict) else None
            stable_id = volume.get('stable_id') if isinstance(volume, dict) else None
            if (not isinstance(mount, str) or not mount.startswith('/') or mount == '/'
                    or any(ord(character) < 32 or ord(character) == 127 for character in mount)
                    or mount in seen or '..' in mount.split('/')):
                raise FenceRejected('Unsafe or repeated source mount')
            seen.add(mount)
            if not isinstance(stable_id, str) or not stable_id.strip():
                raise FenceRejected('Required stable volume identity is missing')
            uuid = volume.get('uuid')
            if not isinstance(uuid, str) or not uuid:
                raise FenceRejected('Required filesystem UUID is missing')
            if os.stat(mount).st_dev == root_device:
                raise FenceRejected('Source volume shares the root filesystem holding the fence journal')
            self.devices[mount] = os.stat(mount).st_dev
            actual = observed.get(mount)
            if sum(1 for entry in observed.values() if entry.get('stable_id') == stable_id and entry.get('uuid') == uuid) != 1:
                raise FenceRejected('Required filesystem has multiple observed mount aliases')
            if (not actual or actual['stable_id'] != stable_id
                    or actual['filesystem'] not in ('ext4', 'xfs')
                    or actual['filesystem'] != volume['filesystem']
                    or actual['uuid'] != uuid):
                raise FenceRejected('Observed source filesystem identity does not match')

    def is_readonly(self, mount):
        return self.observe().get(mount, {}).get('readonly') is True

    def _ioctl(self, mount, request):
        fd = os.open(mount, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if os.fstat(fd).st_dev != self.devices.get(mount):
                raise FenceRejected("Source device changed after observation")
            fcntl.ioctl(fd, request, 0)
            self.mutations += 1
        finally:
            os.close(fd)

    def freeze(self, mount):
        try:
            self._ioctl(mount, 0xC0045877)
            return True
        except OSError as exc:
            if exc.errno == errno.EBUSY:
                return False
            raise

    def thaw(self, mount):
        try:
            self._ioctl(mount, 0xC0045878)
        except OSError as exc:
            if exc.errno != errno.EINVAL:
                raise

    @staticmethod
    def confirm_writable(mount):
        fd = os.open(mount, os.O_WRONLY | os.O_TMPFILE, 0o600)
        try:
            os.write(fd, b'write-authority-check\n')
            os.fsync(fd)
        finally:
            os.close(fd)
