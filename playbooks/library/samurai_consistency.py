#!/usr/bin/python
"""Apply a governed filesystem fence through an Ansible execution."""
import json
import os
import re
import subprocess
import time
from pathlib import Path

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.consistency_boot import FstabBootFence, BootFenceRejected
from ansible.module_utils.consistency_identity import SourceIdentityRejected, source_disk_bindings
from ansible.module_utils.consistency_lease import FenceRejected, FilesystemFence, Journal, LinuxFilesystem
from ansible.module_utils.consistency_services import Services, ServicesRejected
from ansible.module_utils.consistency_units import (UNIT_ACTIONS, UnitJournal, UnitRejected, prove_units,
                                                    start_units, stop_units, validate_units)
from ansible.module_utils.system_disk_copy import CopyRefused, arrive


class UnitPorts:
    """Portas do host para as ações de unidade: systemd, montagens e acesso local ao banco.

    subprocess direto (sem shell): run_command do Ansible falha o módulo quando o binário não existe,
    e a verificação de banco precisa ver a ausência do cliente como resultado, não como falha do módulo.
    """

    def __init__(self):
        self.monotonic = time.monotonic
        self.sleep = time.sleep

    def run(self, argv, text=None):
        try:
            done = subprocess.run(argv, input=text, capture_output=True, text=True, timeout=600, check=False)
        except FileNotFoundError:
            return 127, '', 'command not found'
        except subprocess.TimeoutExpired:
            # O systemd segue com a partida ou a parada: quem chamou lê o estado da unidade e diz o que viu.
            return 124, '', 'command timed out'
        return done.returncode, done.stdout, done.stderr

    @staticmethod
    def mount_state(mount):
        if not os.path.ismount(mount):
            return 'missing'
        for line in Path('/proc/self/mountinfo').read_text().splitlines():
            fields = line.split()
            target = re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), fields[4])
            if target == mount:
                return 'readonly' if 'ro' in fields[5].split(',') else 'writable'
        return 'missing'

    @staticmethod
    def confirm_writable(mount):
        LinuxFilesystem.confirm_writable(mount)


def run_unit_action(module, command):
    """Ações de unidade (passo 7): iniciam, verificam ou param as unidades de dados, sem cerca de volume."""
    if Path('/proc/1/comm').read_text().strip() != 'systemd':
        module.fail_json(msg='Data unit actions require the systemd host boot path')
    action = command['scope']['action']
    changed = action != 'prove_data_units'
    journal = Journal()
    lock = journal.lock()
    try:
        units = validate_units(command['parameters'].get('units'))
        diary = UnitJournal(journal.directory)
        ports = UnitPorts()
        if action == 'start_data_units':
            state, rows = 'UNITS_RUNNING', start_units(units, ports, diary)
        elif action == 'prove_data_units':
            state, rows = prove_units(units, ports, command['parameters'].get('source_settings'),
                                      module.params['target_units'])
        else:
            state, rows = 'UNITS_STOPPED', stop_units(units, ports, diary)
        boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        module.exit_json(changed=changed, consistency_observation=dict(
            scope=command['scope'], boot_id=boot_id, state=state, units=rows, frozen=[], acquired_at=None,
            protection=None))
    except (UnitRejected, FenceRejected, OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        module.fail_json(changed=changed, msg=str(exc))
    finally:
        os.close(lock)


def observed_mounts(module, azure_disks):
    rc, output, error = module.run_command([
        'lsblk', '--json', '--bytes', '--output', 'NAME,SERIAL,FSTYPE,UUID,MOUNTPOINTS',
    ])
    older_lsblk = rc and 'unknown column: MOUNTPOINTS' in error
    if older_lsblk:
        rc, output, error = module.run_command([
            'lsblk', '--json', '--bytes', '--output', 'NAME,SERIAL,FSTYPE,UUID,MOUNTPOINT',
        ])
    if rc:
        raise FenceRejected('Source volume observation failed')
    result = {}
    mount_options = {}
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        fields = line.split()
        target = re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), fields[4])
        mount_options[target] = set(fields[5].split(','))
    def visit(device, serial=None, inherited_stable=None):
        serial = device.get('serial') or serial
        stable = inherited_stable
        if azure_disks is not None:
            name = device.get('name')
            if isinstance(name, str) and name:
                stable = azure_disks.get(os.path.realpath('/dev/' + name), inherited_stable)
        elif isinstance(serial, str) and re.fullmatch(r'vol-?[0-9a-f]+', serial):
            stable = 'vol-' + serial.removeprefix('vol').removeprefix('-')
        mounts = ([device.get('mountpoint')] if older_lsblk else device.get('mountpoints')) or []
        for mount in mounts:
            if mount:
                if mount in result:
                    raise FenceRejected('Ambiguous source mount identity')
                result[mount] = dict(stable_id=stable, filesystem=device.get('fstype'), uuid=device.get('uuid'),
                                     readonly='ro' in mount_options.get(mount, set()))
        for child in device.get('children', []):
            visit(child, serial, stable)
    for device in json.loads(output)['blockdevices']:
        visit(device)
    if older_lsblk:
        rc, mounts, _ = module.run_command(['findmnt', '--json', '--output', 'TARGET'])
        if rc:
            raise FenceRejected('Source mount aliases could not be observed')
        devices = {os.stat(mount).st_dev: details for mount, details in result.items()}
        def add_aliases(rows):
            for row in rows:
                target = row.get('target')
                if target not in result and os.path.exists(target):
                    details = devices.get(os.stat(target).st_dev)
                    if details is not None:
                        result[target] = dict(details)
                add_aliases(row.get('children') or [])
        add_aliases(json.loads(mounts)['filesystems'])
    return result


def resolve_boot_uuid(module, source):
    if os.path.isdir(source):
        argv = ['findmnt', '--noheadings', '--output', 'UUID', '--target', source]
    else:
        device = source
        if not source.startswith('/'):
            rc, device, _ = module.run_command(['findfs', source])
            if rc:
                raise FenceRejected('Boot device identity cannot be resolved')
        argv = ['blkid', '-s', 'UUID', '-o', 'value', '--', device.strip()]
    rc, value, _ = module.run_command(argv)
    if rc or not value.strip() or len(value.split()) != 1:
        raise FenceRejected('Boot filesystem identity cannot be resolved')
    return value.strip()


def main():
    module = AnsibleModule(argument_spec=dict(command=dict(type='dict', required=True),
                                              target_units=dict(type='dict')), supports_check_mode=False)
    if os.geteuid() != 0:
        module.fail_json(msg='Filesystem fencing requires governed privilege escalation')
    if module.params['command'].get('scope', {}).get('action') in UNIT_ACTIONS:
        # Antes da identidade de origem: a candidata não tem a instância da origem no comando.
        return run_unit_action(module, module.params['command'])
    expected_instance = module.params['command'].get('scope', {}).get('source_instance_id')
    try:
        azure_disks = source_disk_bindings(expected_instance)
    except (SourceIdentityRejected, OSError, ValueError, TypeError):
        module.fail_json(msg='Observed source instance does not match the frozen command')
    journal = Journal()
    lock = journal.lock()
    filesystem = None
    try:
        def make_writable(mount):
            rc, _, _ = module.run_command(['mount', '-o', 'remount,rw', '--', mount])
            if rc:
                raise FenceRejected('Candidate write activation failed')

        def make_readonly(mount):
            rc, _, _ = module.run_command(['mount', '-o', 'remount,ro', '--', mount])
            if rc:
                raise FenceRejected('Candidate write block failed')
        if Path('/proc/1/comm').read_text().strip() != 'systemd':
            raise FenceRejected('Verified boot fencing requires the systemd host boot path')
        if any(value in Path('/proc/cmdline').read_text().split() for value in ('fstab=no', 'fstab=0', 'fstab=off')):
            raise FenceRejected('The host boot path disables fstab mount generation')
        for root in ('/etc/systemd/system-generators', '/run/systemd/system-generators', '/usr/local/lib/systemd/system-generators'):
            override = Path(root) / 'systemd-fstab-generator'
            if override.exists() or override.is_symlink():
                raise FenceRejected('A custom fstab generator prevents verified boot fencing')
        for volume in module.params['command']['parameters']['volumes']:
            rc, unit, _ = module.run_command(['systemd-escape', '--path', '--suffix=mount', '--', volume['mount_point']])
            if rc:
                raise FenceRejected('Cannot resolve the source mount unit')
            unit = unit.strip()
            for root in ('/etc/systemd/system', '/run/systemd/system', '/usr/lib/systemd/system'):
                if any((Path(root) / name).exists() or (Path(root) / name).is_symlink()
                       for name in (unit, unit + '.d', 'mount.d')):
                    raise FenceRejected('Custom mount boot unit prevents a verified read-only boot fence')
        filesystem = LinuxFilesystem(lambda: observed_mounts(module, azure_disks), make_writable, FstabBootFence(resolve_uuid=lambda source: resolve_boot_uuid(module, source)), make_readonly)
        # A troca que copia o disco do sistema diz as pastas; sem elas a cerca é só dos volumes.
        copied = module.params['command']['parameters'].get('system_disk')
        fence = FilesystemFence(store=journal, filesystem=filesystem,
                                boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                                services=None if copied is None else Services(
                                    UnitPorts().run, journal.directory, folders=copied['folders'] + copied['files'],
                                    exclude=copied['exclude'], arrive=arrive))
        evidence = fence.execute(module.params['command'])
        module.exit_json(changed=bool(journal.mutations or filesystem.mutations), consistency_observation=evidence)
    except (FenceRejected, BootFenceRejected, ServicesRejected, CopyRefused, OSError, ValueError, KeyError, TypeError) as exc:
        module.fail_json(changed=bool(journal.mutations or getattr(filesystem, "mutations", 0)), msg=str(exc),
                         source_state=getattr(exc, 'source_state', None))
    finally:
        os.close(lock)


if __name__ == '__main__':
    main()
