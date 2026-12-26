#!/usr/bin/python
"""Copy to this server the files that the source keeps on its system disk, from the disk made of its snapshot."""
import ctypes
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import types
from datetime import datetime, timezone

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.consistency_services import Services, ServicesRejected
from ansible.module_utils.system_disk_copy import WORK, CopyRefused, SystemDiskCopy

NEW_MOUNTS = 0x00020000
#: O volume acabou de ser anexado: as partições aparecem logo depois.
APPEAR_SECONDS = 60
#: O disco de A não é deste servidor: nem a lista de discos do LVM de B nem o filtro que a cópia de um volume liga valem.
ANY_DEVICE = ['--config', 'devices { use_devicesfile=0 global_filter=["a|.*|"] }']
#: Com o nome que o grupo já tem, o ``vgimportclone`` espera por ele mesmo para sempre: cada execução usa um nome novo.
GROUP = 'samurai_source_%d' % os.getpid()
MOUNTABLE = frozenset(('xfs', 'ext4', 'ext3', 'ext2'))
RPM_FOLDERS = ('/usr/lib/sysimage/rpm', '/var/lib/rpm')
RPM_FILES = ('rpmdb.sqlite', 'Packages', 'Packages.db')
#: A medida do que a página não listou lê o disco que ainda vem da foto, com A gravando: sem pressa.
MEASURE_SECONDS = 300


def execute(argv, text=None):
    try:
        return subprocess.run(argv, input=text, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                              errors='surrogateescape', check=False)
    except FileNotFoundError:
        return subprocess.CompletedProcess(argv, 127, '', '%s is not installed on the new server' % argv[0])


def run(argv, text=None):
    done = execute(argv, text)
    return done.returncode, done.stdout, done.stderr


def must(code, message, argv):
    done = execute(argv)
    if done.returncode:
        raise CopyRefused(code, '%s: %s' % (message, done.stderr.strip()))
    return done.stdout


def private_mounts():
    """As montagens daqui em diante só existem para este processo e somem com ele."""
    refusal = 'The new server did not isolate the mounts'
    if ctypes.CDLL(None, use_errno=True).unshare(NEW_MOUNTS):
        raise CopyRefused('mounts_not_private', '%s: %s' % (refusal, os.strerror(ctypes.get_errno())))
    must('mounts_not_private', refusal, ['mount', '--make-rprivate', '/'])


def logical_volume(path):
    """O volume lógico de ``/dev/mapper/grupo-volume`` ou ``/dev/grupo/volume``, na forma que o mapper escreve."""
    folder, name = os.path.split(path)
    return re.split('(?<!-)-(?!-)', name, maxsplit=1)[-1] if folder == '/dev/mapper' else name.replace('-', '--')


class SourceDisk:
    """O disco do sistema de A, montado somente leitura. ``mounts`` é o que A tinha montado dele na coleta."""

    def __init__(self, device, mounts, root):
        self.device, self.root, self.groups = device, root, []
        self.mounts = sorted(mount for mount in mounts if mount != '/' and not re.match('/(boot|efi)(/|$)', mount))

    def nodes(self):
        """Tudo o que se apoia no disco anexado. Só ele: o disco de B pode ter o mesmo UUID, se as imagens têm a mesma origem."""
        listed = execute(['lsblk', '--json', '--paths', '--output', 'NAME,TYPE,FSTYPE,UUID,LABEL,PARTUUID,PARTLABEL', self.device])
        found, pending = [], json.loads(listed.stdout)['blockdevices'] if listed.returncode == 0 else []
        while pending:
            node = pending.pop()
            found.append(node)
            pending.extend(node.get('children') or [])
        return found

    def appeared(self):
        deadline = time.monotonic() + APPEAR_SECONDS
        while True:
            run(['udevadm', 'settle', '--timeout=10'])
            nodes = self.nodes()
            members = [node['name'] for node in nodes if node.get('fstype') == 'LVM2_member']
            if members:
                self.open_volume_groups(members)
                nodes = self.nodes()
            if any(node.get('fstype') in MOUNTABLE for node in nodes):
                return nodes
            if time.monotonic() > deadline:
                if any(node.get('fstype') == 'crypto_LUKS' for node in nodes):
                    raise CopyRefused('source_disk_encrypted', 'The system disk of the source is encrypted inside the server, and '
                                      'the new server cannot open it')
                raise CopyRefused('source_disk_unreadable', 'The disk made of the source snapshot does not show a file system')
            time.sleep(2)

    def open_volume_groups(self, members):
        """O grupo ganha outro nome e identidade: o de B pode ser igual, e os dois não podem estar ativos juntos."""
        refusal = 'The volume group of the source system disk could not be opened on the new server'

        def groups():
            listed = must('source_volume_group', refusal, ['pvs'] + ANY_DEVICE + [
                '--noheadings', '--separator', '|', '-o', 'vg_name,pv_name'] + members)
            found = {}
            for name, volume in (line.strip().split('|') for line in listed.splitlines() if '|' in line):
                found.setdefault(name, []).append(volume)
            return found

        for volumes in groups().values():
            self.rename_group(volumes, refusal)
        self.groups = sorted(groups())
        for name in self.groups:
            must('source_volume_group', refusal, ['vgchange'] + ANY_DEVICE + ['-ay', '-K', name])
        run(['udevadm', 'settle', '--timeout=10'])

    def rename_group(self, volumes, refusal):
        """O sistema de B ativa sozinho o grupo que acabou de aparecer, às vezes depois desta leitura. Quem desativa é o mapper:
        com dois grupos de mesmo nome, o LVM não sabe de qual deles se fala."""
        deadline = time.monotonic() + APPEAR_SECONDS
        while True:
            for node in reversed(self.nodes()):
                if node.get('type') == 'lvm':
                    run(['dmsetup', 'remove', node['name']])
            done = execute(['vgimportclone'] + ANY_DEVICE + ['--basevgname', GROUP] + volumes)
            if done.returncode == 0:
                return
            if time.monotonic() > deadline:
                raise CopyRefused('source_volume_group', '%s: %s' % (refusal, done.stderr.strip()))
            time.sleep(2)

    def mount(self, node, mount_point):
        options = 'ro,nosuid,nodev,noexec' + (',nouuid' if node['fstype'] == 'xfs' else '')
        must('source_disk_unreadable', '%s of the source could not be mounted' % (mount_point or '/'),
             ['mount', '-t', node['fstype'], '-o', options, node['name'], self.root + mount_point])

    def mount_root(self, nodes):
        roots, closed = [], []
        for node in nodes:
            if node.get('fstype') in MOUNTABLE:
                try:
                    self.mount(node, '')
                except CopyRefused as refused:
                    # Pode não ser a raiz: só vale como motivo se nenhuma outra partição for.
                    closed.append(refused)
                    continue
                if all(os.path.isfile(self.root + name) for name in ('/etc/passwd', '/etc/fstab')):
                    roots.append(node)
                must('source_disk_unreadable', 'The source disk stayed in use', ['umount', self.root])
        if closed and not roots:
            raise closed[0]
        if len(roots) != 1:
            raise CopyRefused('source_root_not_found', 'The system disk of the source has %d root file systems, and the copy needs '
                              'exactly one' % len(roots))
        self.mount(roots[0], '')
        return roots[0]

    @staticmethod
    def device_of(name, nodes):
        """O dispositivo de uma linha do ``fstab`` de A, dentro do disco anexado."""
        by_name = re.fullmatch('(?:/dev/disk/by-)?(uuid|label|partuuid|partlabel)[=/](.+)', name.replace('"', ''), re.IGNORECASE)
        if by_name:
            field, value = by_name.group(1).lower(), by_name.group(2).lower()
            return next((node for node in nodes if (node.get(field) or '').lower() == value), None)
        number = re.fullmatch(r'/dev/(?:nvme\d+n\d+p|(?:xvd|sd|vd)[a-z]+)(\d+)', name)
        if number:
            return next((node for node in nodes if node.get('type') == 'part'
                         and re.fullmatch(r'.*\D' + number.group(1), node['name'])), None)
        return next((node for node in nodes if node.get('type') == 'lvm'
                     and logical_volume(node['name']) == logical_volume(name)), None)

    def mount_rest(self, nodes, root):
        with open(self.root + '/etc/fstab', encoding='utf-8', errors='surrogateescape') as handle:
            rows = [line.split() for line in handle if line.strip() and not line.lstrip().startswith('#')]
        table = {row[1].rstrip('/'): row for row in rows if len(row) > 3}
        explained = [root] + [self.device_of(row[0], nodes) for row in table.values()]
        spare = [node for node in nodes if node.get('fstype') in MOUNTABLE and node not in explained]
        for mount in self.mounts:
            row = table.get(mount)
            if row and {'bind', 'rbind'}.intersection(row[3].split(',')):
                must('source_disk_unreadable', '%s of the source could not be mounted' % mount,
                     ['mount', '--bind', self.root + row[0], self.root + mount])
                continue
            node = self.device_of(row[0], nodes) if row else None
            if node is None and not spare:
                # Um serviço de A montou aqui outra pasta do mesmo disco: ela já está na foto, no lugar de origem.
                continue
            if node is None or node.get('fstype') not in MOUNTABLE:
                raise CopyRefused('source_disk_changed', '%s was on the system disk of the source when the inventory was '
                                  'collected, and the snapshot does not show where it is. Check its line in /etc/fstab on the '
                                  'source and collect the inventory again' % mount)
            self.mount(node, mount)

    def __enter__(self):
        private_mounts()
        try:
            nodes = self.appeared()
            self.mount_rest(nodes, self.mount_root(nodes))
        except BaseException:
            self.__exit__()
            raise
        return self.root

    def __exit__(self, *_):
        run(['umount', '--recursive', self.root])
        for name in self.groups:
            run(['vgchange'] + ANY_DEVICE + ['-an', name])


def module_of(name, text):
    made = types.ModuleType(name)
    exec(compile(text, name + '.py', 'exec'), made.__dict__)
    return made


class Packages:
    """O coletor da página, aberto sobre o disco de A, com a base de pacotes dele, ou sobre este servidor."""

    def __init__(self, sources, scratch):
        self.collector, self.scratch = module_of('collect_system_disk_data', sources['collector']), scratch
        self.mounts = module_of('collect_service_data_mounts', sources['mounts'])
        self.collector.FOLDER_SECONDS = self.collector.SYSTEM_SECONDS = MEASURE_SECONDS
        self.of_image = None

    def lines(self, options, whose):
        done = subprocess.run(['rpm'] + options + ['-qa', '--qf', self.collector.RPM_QUERY], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=dict(os.environ, LC_ALL='C'), check=False)
        lines = [line for line in done.stdout.decode('utf-8', 'surrogateescape').split('\n') if line]
        if done.returncode or not lines:
            raise CopyRefused('rpm_unread', 'The new server could not read the package database of %s' % whose)
        return lines

    def on(self, root, lines, exclude):
        class Fixed(self.collector.Collector):
            def other_disks(self, mountinfo):
                return set(exclude)

        return Fixed(self.mounts, root=root, rpm=lambda: lines, budget=float('inf'))

    def source(self, root, exclude):
        """A base de A é lida de uma cópia: o rpm grava ao abrir, e o disco está montado só para leitura."""
        folder = next((folder for folder in RPM_FOLDERS if any(os.path.exists(root + folder + '/' + name) for name in RPM_FILES)),
                      None)
        if folder is None:
            raise CopyRefused('rpm_unread', 'The package database of the source was not found on its system disk')
        shutil.copytree(root + folder, self.scratch + '/rpm', ignore=shutil.ignore_patterns('__db.*', '*.lock'))
        return self.on(root, self.lines(['--dbpath', self.scratch + '/rpm'], 'the source'), exclude)

    def here(self):
        if self.of_image is None:
            self.of_image = self.on('', self.lines([], 'its own image'), ())
        return self.of_image


def not_listed(packages, known):
    """O que apareceu em A depois da coleta: a página não mostrou, e a cópia não leva calada."""
    def told(path):
        """O que está dentro de uma pasta da página foi dito com ela."""
        while path not in known and path != '/':
            path = os.path.dirname(path)
        return path in known

    folders = packages.folders()
    rows = [packages.measure(path).row() for path in folders if not told(path)]
    loose = packages.system_files(set(folders))['entries']
    return {'folders': [row for row in rows if row['files'] or row['unread']],
            'system_files': [entry for entry in loose if not told(entry['path'])]}


def main():
    text = dict(type='str', required=True)
    module = AnsibleModule(argument_spec=dict(
        device=text, stage=dict(type='str', required=True, choices=['seed', 'final']), work=dict(type='path', default=WORK),
        plan=dict(type='dict', required=True), captured_at=text, collector=dict(text, no_log=False),
        mounts=dict(text, no_log=False), resume=dict(type='list', elements='str', default=[])))
    plan, work, stage = module.params['plan'], module.params['work'], module.params['stage']
    os.makedirs(work, mode=0o700, exist_ok=True)
    scratch = tempfile.mkdtemp(dir=work)
    os.mkdir(scratch + '/source')
    started = time.monotonic()

    def on_source(error):
        """O caminho que o operador procura é o de A, e não o da pasta em que o disco dele foi montado."""
        return str(error).replace(scratch + '/source', '')

    try:
        with SourceDisk(module.params['device'], plan['mounts'], scratch + '/source') as source:
            opened = Packages(module.params, scratch)
            packages = opened.source(source, plan['exclude'])
            services = Services(run, work)
            quiet = services.quiet() if stage == 'final' else []
            # O preparo ainda confere estes no ar em B. Os demais só voltam na ativação, ou já, se a passagem não terminar.
            back = quiet
            try:
                result = SystemDiskCopy(
                    source=source, packages=packages, image=opened.here, folders=plan['folders'], files=plan['files'],
                    empty=plan['empty'], exclude=plan['exclude'], exact=plan['databases'], generated=plan.get('generated', ''),
                    work=work, run=run, stopped_here=quiet,
                    captured_at=datetime.fromisoformat(module.params['captured_at'].replace('Z', '+00:00')).timestamp(),
                ).pass_over(stage)
                back = [unit for unit in quiet if unit in module.params['resume']]
            finally:
                services.each('start', back)
            if stage == 'seed':
                result['not_listed'] = not_listed(packages, set(plan['known']))
        result.update(seconds=round(time.monotonic() - started), measured_at=datetime.now(timezone.utc).isoformat())
        module.exit_json(changed=result['files_copied'] > 0, copy=result)
    except CopyRefused as error:
        module.fail_json(msg=on_source(error), code=error.code)
    except (OSError, KeyError, TypeError, ValueError, ServicesRejected) as error:
        module.fail_json(msg='The system disk of the source could not be copied: %s' % on_source(error), code='copy_failed')
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


if __name__ == '__main__':
    main()
