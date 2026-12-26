"""Para os serviços de um servidor inteiro, para ninguém gravar no disco do sistema enquanto ele é copiado, e os religa.

Congelar o disco do sistema pararia o próprio servidor. Aqui para tudo o que tem processo vivo ou acorda alguém, menos o que
mantém o servidor de pé e a porta por onde o motor chega. Quem parou não volta sozinho, nem num reinício: cada unidade ganha
uma condição que só vale quando o motor devolve a escrita.
"""
import os
import re
import signal
import time

MARKER = 'held'
DROP_IN = '00-samurai-consistency.conf'
UNITS = '/etc/systemd/system'
#: Parar um banco grande leva minutos. Depois disto a parada é desfeita e a unidade é nomeada.
STOP_SECONDS = 300
#: Tarefa agendada no meio do trabalho, ou sessão de alguém com arquivo das pastas aberto para gravar: espera terminar.
UNFINISHED_SECONDS = 120
#: Quem executa as tarefas agendadas. O arquivo aberto é da tarefa, e ela continua quando a unidade para.
SCHEDULERS = frozenset(('crond.service', 'atd.service'))
START_SECONDS = 120
#: Serviço que sobe e cai logo em seguida não está no ar.
SETTLE_SECONDS = 5
TRIGGERS = ('timer', 'path', 'socket')
#: Sistema, rede, acesso, contas, relógio, log, disco e agente da nuvem. O log não está nas pastas copiadas.
ESSENTIAL = re.compile(r'''
    (systemd-.* | dbus(-.*)? | init | sshd(-.*)? | NetworkManager(-.*)? | network | nm-.* | dhcpcd | wpa_supplicant | firewalld
    | nftables | ip6?tables | ebtables | polkit | auditd | rsyslog | syslog(-ng)? | chronyd | ntpd | sssd(-.*)? | winbind | nslcd
    | nscd | oddjobd | (.*-)?getty | autovt | user | user-runtime-dir | tuned | irqbalance | rngd | haveged | lvm2-.* | dm-event
    | blk-availability | multipathd | iscsi | iscsid | iscsiuio | mdmonitor.* | rpcbind | rpc-.* | gssproxy | nfs-(idmapd|blkmap)
    | autofs | amazon-ssm-agent | waagent | cloud-.* | hyperv.* | qemu-guest-agent | acpid | kdump | dracut-.* | emergency | rescue)
    (@.*)? \.(service|socket|timer|path)
    ''', re.VERBOSE)
#: O que muda na pasta de uma conta só porque alguém entrou no servidor.
OF_A_SESSION = re.compile(r'(/home/[^/]+|/root)(/\.(ansible|cache|bash_history|lesshst|viminfo|python_history|Xauthority)(/.*)?)?')


class ServicesRejected(RuntimeError):
    pass


def unit_of(cgroup):
    """A unidade do systemd de um processo, pelo que ``/proc/<pid>/cgroup`` diz."""
    for line in cgroup.splitlines():
        _, controller, path = line.split(':', 2)
        if controller in ('', 'name=systemd'):
            unit = next((part for part in path.split('/') if part.endswith(('.service', '.scope'))), None)
            if unit:
                return unit
    return None


class Services:
    """``folders`` são as pastas e arquivos da cópia, ``exclude`` os discos montados dentro delas. ``run`` executa um comando e
    devolve código, saída e erro. ``arrive`` põe no lugar, em B, o que esperava a ativação."""

    def __init__(self, run, directory, *, folders=(), exclude=(), arrive=lambda run: [], proc='/proc', units=UNITS,
                 linger='/var/lib/systemd/linger', kill=os.kill, sleep=time.sleep, monotonic=time.monotonic):
        self.run, self.marker, self.proc, self.units, self.linger = run, os.path.join(str(directory), MARKER), proc, units, linger
        self.kill, self.door = kill, None
        self.folders, self.arrive = tuple(folder.rstrip('/') for folder in folders), arrive
        self.exclude, self.sleep, self.monotonic = frozenset(exclude), sleep, monotonic

    # ── O que roda ──

    def read(self, pid, name):
        with open('%s/%s/%s' % (self.proc, pid, name), encoding='utf-8', errors='replace') as handle:
            return handle.read()

    def pids(self):
        return [name for name in os.listdir(self.proc) if name.isdigit()]

    def unit(self, pid):
        try:
            return unit_of(self.read(pid, 'cgroup'))
        except OSError:
            return None

    def alive(self):
        """As unidades com processo. O que é do kernel não tem unidade."""
        return {unit for unit in map(self.unit, self.pids()) if unit}

    def opened(self, pid):
        """Os arquivos que um processo tem abertos, e se é para gravar."""
        try:
            for name in os.listdir('%s/%s/fd' % (self.proc, pid)):
                target = os.readlink('%s/%s/fd/%s' % (self.proc, pid, name))
                if target.startswith('/'):
                    flags = re.search(r'^flags:\s*([0-7]+)', self.read(pid, 'fdinfo/' + name), re.MULTILINE)
                    yield target, bool(flags and int(flags.group(1), 8) & os.O_ACCMODE)
        except OSError:
            return

    def copied(self, path):
        return any(path == folder or path.startswith(folder + '/') for folder in self.folders) and not any(
            path == mount or path.startswith(mount + '/') for mount in self.exclude) and not OF_A_SESSION.fullmatch(path)

    def writers(self):
        """Quem tem arquivo das pastas da cópia aberto para gravar: unidade, programa e arquivo."""
        found = []
        for pid in self.pids():
            for path, writing in self.opened(pid):
                if writing and self.copied(path):
                    found.append((self.unit(pid) or 'no unit', self.name(pid), path))
                    break
        return found

    def name(self, pid):
        try:
            return self.read(pid, 'comm').strip()
        except OSError:
            return 'process ' + pid

    def reach(self):
        """Por onde o motor chega: os pais deste processo, e quem mantém um túnel de rede."""
        pid, units = str(os.getpid()), set()
        while pid not in ('0', '1'):
            units.add(self.unit(pid))
            pid = self.read(pid, 'stat').rsplit(')', 1)[1].split()[1]
        return units | {self.unit(pid) for pid in self.pids() if any(path == '/dev/net/tun' for path, _ in self.opened(pid))}

    # ── O que para ──

    def listed(self, kinds, states):
        code, output, _ = self.run(['systemctl', 'list-units', '--plain', '--no-legend', '--all', '--full',
                                    '--type=' + ','.join(kinds), '--state=' + ','.join(states)])
        if code:
            raise ServicesRejected('The service manager did not list its units')
        return [line.split()[0] for line in output.splitlines() if line.strip()]

    def shown(self, unit, name):
        return self.run(['systemctl', 'show', '--property=' + name, '--', unit])[1].partition('=')[2].strip()

    def lingers(self, unit):
        """Serviço de uma conta que roda sem ela entrar no servidor."""
        number = re.fullmatch(r'user@(\d+)\.service', unit)
        if number is None or not os.path.isdir(self.linger):
            return False
        code, output, _ = self.run(['getent', 'passwd', number.group(1)])
        return not code and output.split(':')[0] in os.listdir(self.linger)

    def stays(self, unit):
        if self.door is None:
            self.door = self.reach()
        return unit in self.door or ESSENTIAL.fullmatch(unit) is not None and not self.lingers(unit)

    def alive_services(self):
        return {unit for unit in self.alive() if unit.endswith('.service') and not self.stays(unit)}

    def found(self):
        """O que para (quem acorda alguém, quem está subindo e quem tem processo), quem tem de voltar com processo, e os demais
        ativos, que já rodaram e saíram."""
        active = [unit for unit in self.listed(['service'], ['active']) if not self.stays(unit)]
        starting = [unit for unit in self.listed(['service'], ['activating', 'reloading']) if not self.stays(unit)]
        alive = self.alive_services()
        running = [unit for unit in active if unit in alive and self.shown(unit, 'RefuseManualStop') != 'yes']
        waking = [unit for unit in self.listed(TRIGGERS, ['active']) if not self.stays(unit) and not any(
            self.stays(woken) for woken in self.shown(unit, 'Triggers').split())]
        return {'units': waking + starting + running, 'running': running,
                'active': [unit for unit in active if unit not in running]}

    def outlived(self):
        """Serviço que o systemd dá por parado e ainda tem programa no ar. Em B ninguém o ligaria."""
        return sorted(unit for unit in self.alive_services() if self.shown(unit, 'ActiveState') in ('inactive', 'failed'))

    def unfinished(self):
        """Quem está no meio de um trabalho que não se interrompe: tarefa de timer ou de cron, e arquivo aberto numa sessão."""
        jobs = ['%s is in the middle of its work' % unit for unit in self.listed(['service'], ['activating'])
                if self.shown(unit, 'Type') == 'oneshot' and ESSENTIAL.fullmatch(unit) is None]
        jobs += ['%s is stopped, and %s, which it started, is still running' % task for task in self.left(self.outlived())]
        return jobs + ['%s writes to %s and does not belong to a service of this server' % (name, path)
                       for unit, name, path in self.writers() if not unit.endswith('.service') or unit in SCHEDULERS]

    def wait(self, limit, left):
        """Espera a lista esvaziar e devolve o que sobrou nela."""
        deadline = self.monotonic() + limit
        while True:
            still = left()
            if not still or self.monotonic() > deadline:
                return still
            self.sleep(1)

    def stop(self, save, patient=True):
        """Para tudo e devolve o registro. ``save`` grava o registro antes de qualquer mudança: a volta depende dele. Só na volta
        para A, B para sem esperar trabalho nenhum terminar."""
        unfinished = self.wait(UNFINISHED_SECONDS, self.unfinished) if patient else []
        if unfinished:
            raise ServicesRejected('%s. Wait for it to end, or close it, and start again. Nothing was stopped' % unfinished[0])
        record = dict(self.found(), stopped_at=None)
        units = record['units']
        save(record)
        self.hold(units)
        self.each('stop', units)
        self.end_tasks(units, patient)

        def busy():
            left = ['%s did not stop: %s is still running' % task for task in self.left(units + self.outlived())]
            return left or patient and ['%s did not stop writing to %s' % (name, path) for _, name, path in self.writers()]

        still = self.wait(STOP_SECONDS, busy)
        if still:
            raise ServicesRejected(still[0])
        record['stopped_at'] = time.time_ns()
        # O que os serviços gravaram por último ainda está na memória, e a foto só leva o que está no disco.
        os.sync()
        save(record)

    def left(self, units):
        """Quem continua no ar depois da parada: a unidade e o programa."""
        return sorted({(self.unit(pid), self.name(pid)) for pid in self.pids() if self.unit(pid) in units})

    def end_tasks(self, units, patient):
        """A tarefa do cron continua quando ele para. Em A ela termina o que está fazendo; o anacron, que dorme até uma hora antes
        da tarefa dele, sai com este sinal, e na hora seguinte o cron o chama de novo. Na volta para A, B não espera nenhuma."""
        left = [] if patient else sorted({unit for unit, _ in self.left(units + self.outlived())})
        if left:
            self.run(['systemctl', 'kill', '--signal=SIGKILL', '--'] + left)
        for pid in self.pids() if patient else []:
            if self.unit(pid) in SCHEDULERS.intersection(units) and self.name(pid) == 'anacron':
                self.kill(int(pid), signal.SIGUSR1)

    def quiet(self):
        """Em B, na última passagem: para sem segurar. Um serviço gravaria o próprio estado por cima do de A ao parar."""
        units = self.found()['units']
        self.each('stop', units)
        return units

    def each(self, action, units):
        if units:
            self.run(['systemctl', action, '--'] + units)

    # ── O que segura ──

    def drop_in(self, unit):
        return '%s/%s.d/%s' % (self.units, unit, DROP_IN)

    def hold(self, units):
        for unit in units:
            path = self.drop_in(unit)
            os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
            with open(path, 'w', encoding='ascii') as handle:
                handle.write('[Unit]\nConditionPathExists=!%s\n' % self.marker)
                handle.flush()
                os.fsync(handle.fileno())
        with open(self.marker, 'w', encoding='ascii') as handle:
            handle.flush()
            os.fsync(handle.fileno())
        self.reload()

    def reload(self):
        if self.run(['systemctl', 'daemon-reload'])[0]:
            raise ServicesRejected('The service manager did not reload its units')

    def verify(self, record):
        """Continua parado: a condição está no lugar e nenhuma unidade voltou."""
        back = sorted(self.alive().intersection(record['units']))
        if back:
            raise ServicesRejected('%s is running again' % back[0])
        if not os.path.exists(self.marker) or not all(os.path.exists(self.drop_in(unit)) for unit in record['units']):
            raise ServicesRejected('The stopped services are no longer held')

    def verify_untouched(self, record):
        """Nenhum arquivo da cópia mudou depois da parada: o que B tem é o que A tem."""
        self.verify(record)
        for top in self.folders:
            for path in self.under(top):
                if self.copied(path) and os.lstat(path).st_ctime_ns > record['stopped_at']:
                    raise ServicesRejected('%s changed on the source after its services stopped' % path)

    def under(self, top):
        if os.path.lexists(top):
            yield top
        for folder, folders, names in os.walk(top):
            folders[:] = [name for name in folders if folder + '/' + name not in self.exclude]
            for name in folders + names:
                yield folder + '/' + name

    # ── A volta ──

    def start(self, record):
        """Tira a condição e religa quem estava no ar. Repetir não muda nada."""
        if os.path.exists(self.marker):
            os.unlink(self.marker)
        for unit in record['units']:
            path = self.drop_in(unit)
            if os.path.exists(path):
                os.unlink(path)
            try:
                os.rmdir(os.path.dirname(path))
            except OSError:
                continue
        self.reload()
        self.each('reset-failed', record['units'])
        self.each('start', record['units'] + record['active'])
        down = self.wait(START_SECONDS, lambda: sorted(set(record['running']) - self.alive()))
        if down:
            raise ServicesRejected('%s did not start again' % ', '.join(down))

    def activate(self):
        """Em B: o que esperava vai para o lugar, e o que estava ativo em A sobe com os arquivos de A. O banco de um volume segue
        mascarado: quem o inicia é a etapa dele. O que a imagem não tem volta nomeado."""
        wanted = self.arrive(self.run)
        self.reload()
        state = {unit: self.shown(unit, 'LoadState') for unit in wanted['units'] + wanted['active']}
        here = [unit for unit in wanted['units'] if state[unit] == 'loaded']
        self.each('restart', here)
        self.each('start', [unit for unit in wanted['active'] if state[unit] == 'loaded'])

        def down():
            alive = self.alive()
            return [unit for unit in here if unit in wanted['running']
                    and (unit not in alive or self.shown(unit, 'NRestarts') not in ('', '0'))]

        if not self.wait(START_SECONDS, down):
            self.sleep(SETTLE_SECONDS)
        if down():
            raise ServicesRejected('%s runs on the source and did not stay up on the new server' % ', '.join(down()))
        return {'started': here, 'absent': sorted(unit for unit in state if state[unit] == 'not-found')}
