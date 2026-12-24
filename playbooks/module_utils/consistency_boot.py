"""Keep required data mounts read-only across source reboots until disposition."""
import os
import tempfile
from pathlib import Path


def escaped(value):
    return value.replace('\\', '\\134').replace(' ', '\\040').replace('\t', '\\011')


class BootFenceRejected(RuntimeError):
    pass


def _digits(value):
    return isinstance(value, str) and value.isdecimal() and len(value) <= 3


def fstab_target(source, *, read_only):
    """Linha alvo do fstab do candidato, a partir da linha original da origem (casada por UUID).

    `source` traz só `fs_mntops`, `fs_freq` e `fs_passno` da origem. Opção que o destino não aceita
    (a mesma lista que a pausa recusa, `x-systemd.*`) faz a linha voltar a `defaults,nofail`, com o motivo.
    Sem as opções da origem, devolve `source_options_not_informed` e quem chama mantém o comportamento
    de antes. `ro` da origem continua `ro`; sem `ro`, rw é o padrão do fstab e não é escrito.
    """
    # `nofail` só entra no caminho recusado: ali a opção original foi trocada, e a linha vira um
    # `defaults` seguro (o disco de dados não segura o boot). Nos demais caminhos, B copia A.
    base = ['defaults', 'nofail'] + (['ro'] if read_only else [])
    if not isinstance(source, dict):
        return {'status': 'source_options_not_informed', 'options': None, 'dump': None, 'pass': None, 'refused': []}
    mntops = [option for option in str(source.get('fs_mntops') or '').split(',') if option]
    freq, passno = source.get('fs_freq'), source.get('fs_passno')
    if not mntops or not _digits(freq) or not _digits(passno):
        return {'status': 'source_options_not_informed', 'options': None, 'dump': None, 'pass': None, 'refused': []}
    refused = [option for option in mntops if option.startswith('x-systemd.')]
    if refused:
        return {'status': 'defaults_refused', 'options': base, 'dump': int(freq), 'pass': int(passno),
                'refused': refused}
    kept = [option for option in mntops if option not in ('ro', 'rw')]
    if read_only or 'ro' in mntops:
        kept.append('ro')
    return {'status': 'applied', 'options': kept, 'dump': int(freq), 'pass': int(passno), 'refused': []}


class FstabBootFence:
    def __init__(self, path='/etc/fstab', resolve_uuid=None):
        self.path = Path(path)
        self.resolve_uuid = resolve_uuid
        if self.path.is_symlink():
            raise BootFenceRejected("Symbolic fstab paths are not supported")

    def _check_aliases(self, volumes):
        for line in self.path.read_text().splitlines():
            fields = line.split()
            if line.lstrip().startswith('#') or len(fields) < 4:
                continue
            if (not fields[0].startswith('UUID=') and fields[2] not in ('ext4', 'xfs', 'auto')
                    and not {'bind', 'rbind'} & set(fields[3].split(','))):
                continue
            identity = fields[0][5:] if fields[0].startswith('UUID=') else None
            if identity is None and self.resolve_uuid is not None:
                identity = self.resolve_uuid(fields[0])
            if not identity:
                raise BootFenceRejected('Cannot exclude an alias with unresolved boot identity')
            for volume in volumes:
                if identity.casefold() == volume['uuid'].casefold() and fields[1] != escaped(volume['mount_point']):
                    raise BootFenceRejected('Another boot mount aliases a required filesystem')

    def capture(self, volumes):
        self._check_aliases(volumes)
        lines = self.path.read_text().splitlines()
        saved = {}
        for volume in volumes:
            mount = escaped(volume['mount_point'])
            matches = [line for line in lines if not line.lstrip().startswith('#')
                       and len(line.split()) >= 4 and line.split()[1] == mount]
            if len(matches) > 1 or any(line.split()[2] not in ('ext4', 'xfs') for line in matches):
                raise BootFenceRejected('Ambiguous required filesystem boot configuration')
            saved[mount] = matches[0] if matches else None
        return saved

    def protect(self, volumes, original):
        self._check_aliases(volumes)
        changes = {}
        for volume in volumes:
            mount = escaped(volume['mount_point'])
            previous = original[mount]
            options = previous.split()[3].split(',') if previous else ['defaults']
            options = [opt for opt in options if opt not in ('rw', 'ro', 'noauto', 'nofail')]
            if any(opt.startswith('x-systemd.') for opt in options):
                raise BootFenceRejected('Custom mount boot ordering is not supported by this fence')
            changes[mount] = '{} {} {} {} 0 2'.format(
                'UUID=' + volume['uuid'], mount, volume['filesystem'], ','.join(options + ['ro']))
        self._replace(changes)

    def verify(self, volumes):
        try:
            current = self.capture(volumes)
        except BootFenceRejected:
            return False
        return all(current[escaped(v['mount_point'])] is not None
                   and current[escaped(v['mount_point'])].split()[0] == 'UUID=' + v['uuid']
                   and 'ro' in current[escaped(v['mount_point'])].split()[3].split(',')
                   and not set(current[escaped(v['mount_point'])].split()[3].split(',')) & {'rw', 'noauto', 'nofail'}
                   for v in volumes)

    def source_fstab(self, boot_entries, volumes):
        """Opções da origem por UUID (`fs_mntops`, `fs_freq`, `fs_passno`); None se a pausa não as guardou."""
        if not isinstance(boot_entries, dict):
            return None
        rows = []
        for volume in volumes:
            line = boot_entries.get(escaped(volume['mount_point']))
            if not line:
                continue
            fields = line.split()
            rows.append({'uuid': volume['uuid'],
                         'fs_mntops': fields[3] if len(fields) > 3 else '',
                         'fs_freq': fields[4] if len(fields) > 4 else '0',
                         'fs_passno': fields[5] if len(fields) > 5 else '0'})
        return rows

    def activate(self, volumes):
        """Ativa o candidato na mesma linha do fstab e devolve o recibo de cada volume.

        Com opções da origem (`source_fstab`), a linha recebe opções, dump e pass da origem para o UUID.
        Sem elas, mantém o comportamento antigo (ro vira rw). O recibo traz a linha que ficou gravada,
        conferida por releitura do arquivo.
        """
        previous = self.capture(volumes)
        changes, receipts = {}, []
        for volume in volumes:
            mount = escaped(volume['mount_point'])
            line = previous[mount]
            if line is None:
                raise BootFenceRejected('Candidate boot mount is missing')
            fields = line.split()
            target = fstab_target(volume.get('source_fstab'), read_only=False)
            if target['status'] == 'source_options_not_informed':
                options = [option for option in fields[3].split(',') if option not in ('ro', 'rw')]
                fields[3] = ','.join(options + ['rw'])
            else:
                fields[3] = ','.join(target['options'])
                fields[4], fields[5] = str(target['dump']), str(target['pass'])
            fields[0] = 'UUID=' + volume['uuid']
            changes[mount] = ' '.join(fields)
            receipts.append({'uuid': volume['uuid'], 'mount_point': volume['mount_point'],
                             'status': target['status'], 'refused': target['refused'],
                             'options': fields[3], 'dump': fields[4], 'pass': fields[5],
                             'line': changes[mount]})
        self._replace(changes)
        current = {}
        for line in self.path.read_text().splitlines():
            fields = line.split()
            if len(fields) >= 4 and not line.lstrip().startswith('#'):
                current[fields[1]] = line
        for receipt in receipts:
            receipt['line_verified'] = current.get(escaped(receipt['mount_point'])) == receipt['line']
        return receipts

    def restore(self, original):
        self._replace(original)

    def _replace(self, changes):
        before = self.path.stat()
        lines = self.path.read_text().splitlines()
        result = []
        consumed = set()
        for line in lines:
            fields = line.split()
            mount = fields[1] if len(fields) >= 4 and not line.lstrip().startswith('#') else None
            if mount not in changes:
                result.append(line)
            elif mount not in consumed:
                consumed.add(mount)
                if changes[mount] is not None:
                    result.append(changes[mount])
        result.extend(value for mount, value in changes.items() if mount not in consumed and value is not None)
        fd, temporary = tempfile.mkstemp(dir=self.path.parent)
        try:
            os.fchmod(fd, before.st_mode & 0o777)
            for attribute in os.listxattr(self.path):
                os.setxattr(temporary, attribute, os.getxattr(self.path, attribute))
            os.fchown(fd, before.st_uid, before.st_gid)
            with os.fdopen(fd, 'w') as stream:
                stream.write('\n'.join(result) + '\n')
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
