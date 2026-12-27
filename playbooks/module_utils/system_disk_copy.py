"""Copia para B o que o disco do sistema de A guarda fora dos pacotes, arquivo por arquivo.

Lê o disco de A montado somente leitura a partir da foto e escreve no disco do sistema de B. Duas passagens: a primeira com
A gravando, a segunda com os serviços de A parados, que só repete o que mudou. Cada passagem relê em B o que escreveu e
devolve uma soma de cada lado, com conteúdo, dono, permissões, atributos, links e data.

Quem diz o que o pacote entregou é o coletor da página (collect_system_disk_data.py), recebido pronto: a lista da página e a
cópia não podem discordar. Só entram as pastas e os arquivos que o plano congelou, por inteiro: com root, a cópia abre também o
que a conta da coleta não abriu. Fica de fora o que um programa grava sozinho, pelos nomes que vêm no plano.
"""
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import struct
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor

SCHEMA = 'samurai.system_disk_copy/v1'
#: Em B, ao lado do diário da cópia dos volumes. Já é estado do sistema para quem mede o servidor depois.
WORK = '/var/lib/samurai-replicate/system-disk'
#: Na mesma pasta: o que a última passagem inteira deixou, e tudo o que cada passagem já escreveu ou ia escrever.
MANIFEST, WRITTEN = 'manifest.json', 'written.json'
#: Em A, o diário da cerca. Está na foto da segunda passagem.
JOURNAL = '/.samurai-consistency/source.json'
BLOCK = 1024 * 1024
#: Arquivo pequeno num volume que ainda vem da foto: o tempo é de espera por leitura, não de processador.
WORKERS = 16
BATCH = 1024
MAX_ENTRIES = 1_000_000
#: O kernel grava o conteúdo até meio minuto depois da data. Arquivo mexido perto da foto é relido na segunda passagem.
UNSETTLED_SECONDS = 15 * 60
#: Sobra no disco de B depois da cópia.
RESERVE_BYTES = 512 * 1024 * 1024
#: O que põe o sistema para trabalhar sozinho. Espera em B até a ativação: antes dela quem trabalha é A.
STARTS_WORK = re.compile(r'/etc/(cron\.[^/]+|systemd|init\.d|rc\.d|rc[0-6]\.d|xinetd\.d|udev|NetworkManager/dispatcher\.d)(/.*)?'
                         r'|/etc/(anacrontab|crontab|rc\.local)|/usr/(local/)?lib/systemd(/.*)?|/var/spool/(at|cron)(/.*)?'
                         r'|/(etc|var/lib)/cloud(/.*)?|/var/lib/systemd/linger(/.*)?')
#: As contas que rodam serviço sem entrar no servidor. É estado do systemd, como o link que habilita uma unidade.
LINGER = '/var/lib/systemd/linger'
#: Pasta de trabalho do Ansible, o diário do systemd, que leva a identidade do servidor no nome, e o que segura os serviços de A.
NOT_KEPT = re.compile(r'(/home/[^/]+|/root)/\.ansible/(tmp|cp)(/.*)?|/var/log/journal(/.*)?'
                      r'|/etc/systemd/system/[^/]+/00-samurai-consistency\.conf')
#: O que B já tinha lido ou montado a partir destes arquivos, e o comando que refaz. Vale o começo do caminho.
REBUILT = (('/etc/ld.so.conf', ('ldconfig',)),
           ('/etc/pki/ca-trust/source/', ('update-ca-trust', 'extract')),
           ('/etc/modules-load.d/', ('systemctl', 'restart', 'systemd-modules-load.service')),
           ('/etc/sysctl.', ('systemctl', 'restart', 'systemd-sysctl.service')),
           ('/etc/tmpfiles.d/', ('systemd-tmpfiles', '--create')),
           ('/etc/rsyslog.', ('systemctl', 'try-restart', 'rsyslog.service')),
           ('/etc/chrony.', ('systemctl', 'try-restart', 'chronyd.service')),
           ('/etc/firewalld/', ('systemctl', 'try-restart', 'firewalld.service')))
SWAP_MARK = (4086, b'SWAPSPACE2')
LABEL, ACLS = 'security.selinux', ('system.posix_acl_access', 'system.posix_acl_default')
#: O que o kernel de B responde por um arquivo que A gravou com o SELinux desligado: com ele, nenhum serviço o lê.
UNLABELED = b':unlabeled_t:'
#: Conforme a versão, o restorecon lê estes sinais do nome como padrão ou como letra: arquivo com eles é rotulado sem ele.
PATTERN, LABELS_ASKED = re.compile(r'[\\*?\[{]'), 256
#: Para root, o XFS mostra a mesma ACL com um segundo nome, que guarda os números de conta de A sem tradução.
NOT_CARRIED = frozenset(('security.ima', 'security.evm', 'trusted.SGI_ACL_FILE', 'trusted.SGI_ACL_DEFAULT'))
ACL_USER, ACL_GROUP = 0x02, 0x08
FIRST_PERSON = 1000
KEYS = '/.ssh/authorized_keys'
ROOT_KEYS = '/root' + KEYS
#: Caminhos nomeados em cada lista do relatório.
MAX_TOLD = 200

Entry = namedtuple('Entry', 'kind mode uid gid size used mtime ctime inode device links')
KINDS = {stat.S_IFDIR: 'folder', stat.S_IFREG: 'file', stat.S_IFLNK: 'link', stat.S_IFIFO: 'pipe', stat.S_IFCHR: 'char',
         stat.S_IFBLK: 'block', stat.S_IFSOCK: 'socket'}


class CopyRefused(RuntimeError):
    """A cópia não pode seguir. ``code`` é estável; a mensagem diz o caminho e o que fazer."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def look(path):
    """O que há num caminho, sem seguir link."""
    info = os.lstat(path)
    kind = KINDS[stat.S_IFMT(info.st_mode)]
    size = info.st_size if kind == 'file' else 0
    return Entry(kind, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, size, min(size, info.st_blocks * 512),
                 info.st_mtime_ns, info.st_ctime_ns, info.st_ino, info.st_dev, info.st_nlink)


def look_if_there(path):
    """``None`` também quando o que era arquivo em B virou pasta em A: dentro de um arquivo não há nada."""
    try:
        return look(path)
    except (FileNotFoundError, NotADirectoryError):
        return None


class Accounts:
    """As contas de um dos lados, pelo arquivo local dele."""

    def __init__(self, root):
        self.root = root
        self.read()

    def read(self):
        self.users, self.user_name = self.table('/etc/passwd')
        self.groups, self.group_name = self.table('/etc/group')

    def lines(self, name):
        try:
            with open(self.root + name, encoding='utf-8', errors='surrogateescape') as handle:
                return handle.read().split('\n')
        except FileNotFoundError:
            return []

    def table(self, name):
        rows = [line.split(':') for line in self.lines(name) if line.count(':') >= 3]
        known = [row for row in rows if row[2].isdigit()]
        return {row[0]: row for row in known}, {int(row[2]): row[0] for row in reversed(known)}

    def people(self):
        """As contas de pessoa, pela regra da etapa que as leva antes da cópia (``read_local_accounts.py``)."""
        settings = dict(line.split()[:2] for line in self.lines('/etc/login.defs') if len(line.split()) > 1)
        first = settings.get('UID_MIN', '')
        first = int(first) if first.isdigit() else FIRST_PERSON
        return {name: row for name, row in self.users.items() if int(row[2]) >= first}

    def members(self, group):
        return set(self.groups[group][3].split(',')) if group in self.groups else set()


def digest_of(path, forget=False):
    """Soma do conteúdo. ``forget`` descarta a memória do sistema antes: a leitura vem do disco."""
    measured = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if forget:
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        for block in iter(lambda: os.read(fd, BLOCK), b''):
            measured.update(block)
    finally:
        os.close(fd)
    return measured.hexdigest()


def filled(fd, size):
    """Os trechos do arquivo que têm conteúdo; entre eles há buraco."""
    at = 0
    while at < size:
        try:
            start = os.lseek(fd, at, os.SEEK_DATA)
        except OSError as error:
            if error.errno != errno.ENXIO:
                raise
            return
        at = os.lseek(fd, start, os.SEEK_HOLE)
        yield start, min(at, size)


def copy_content(source, target):
    """Copia para um arquivo novo, com os mesmos buracos, e devolve a soma do que leu."""
    measured, empty = hashlib.sha256(), bytes(BLOCK)

    def skip(start, end):
        for at in range(start, end, BLOCK):
            measured.update(empty[:end - at])

    reader = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        writer = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            size, at = os.fstat(reader).st_size, 0
            for start, end in filled(reader, size):
                skip(at, start)
                at = start
                while at < end:
                    block = os.pread(reader, min(BLOCK, end - at), at)
                    if not block:
                        raise CopyRefused('source_unreadable', '%s ended before its size' % source)
                    measured.update(block)
                    written = 0
                    while written < len(block):
                        written += os.pwrite(writer, block[written:], at + written)
                    at += len(block)
            skip(at, size)
            os.ftruncate(writer, size)
        finally:
            os.close(writer)
    finally:
        os.close(reader)
    return measured.hexdigest()


def is_swap(path, size):
    if size < BLOCK:
        return False
    with open(path, 'rb') as handle:
        handle.seek(SWAP_MARK[0])
        return handle.read(len(SWAP_MARK[1])) == SWAP_MARK[1]


def attributes_of(path):
    found = {}
    for name in os.listxattr(path, follow_symlinks=False):
        try:
            found[name] = os.getxattr(path, name, follow_symlinks=False)
        except OSError as error:
            if error.errno != errno.ENODATA:
                raise
    return {name: value for name, value in found.items() if name not in NOT_CARRIED}


def not_listed(packages, known):
    """O que está em A e a página não disse: a cópia não leva calada. Vale nas duas passagens, porque A grava entre elas.

    ``packages`` é o coletor da página sobre o disco de A, e ``known`` são os caminhos que a lista conta. ``pending`` são as áreas
    que o prazo cortou.
    """
    look = packages.look
    # O que a cópia nunca leva, como a condição que segura parados os serviços de A, não é arquivo que faltou na página.
    packages.look = lambda folder, path, system=False: NOT_KEPT.fullmatch(path) or look(folder, path, system)

    def told(path):
        """O que está dentro de uma pasta da página foi dito com ela."""
        while path not in known and path != '/':
            path = os.path.dirname(path)
        return path in known

    folders = packages.folders()
    rows = [packages.measure(path).row() for path in folders if not told(path)]
    loose = packages.system_files(set(folders))
    return {'folders': [row for row in rows if row['files'] or row['unread'] or not row['complete']],
            'system_files': [entry for entry in loose['entries'] if not told(entry['path'])], 'pending': loose['pending']}


class SystemDiskCopy:
    """Uma passagem. ``packages`` e ``image`` são o coletor da página, aberto sobre o disco de A e sobre B; ``run`` executa um
    comando em B e devolve código, saída e erro."""

    def __init__(self, *, source, packages, image, folders, files, work, run, empty=(), exclude=(), exact=(), generated='',
                 captured_at=None, stopped_here=(), target='', workers=WORKERS):
        self.source, self.target, self.packages, self.image = source.rstrip('/'), target.rstrip('/'), packages, image
        self.folders, self.files = tuple(folders), tuple(files) + (LINGER,)
        #: Pastas de log e cache: vão sem os arquivos, porque a conta do programa não as criaria.
        self.empty = tuple(empty)
        #: Pontos de montagem de outros discos e da rede, e as pastas em que B não pode ter arquivo que A não tem.
        self.exclude, self.exact = frozenset(exclude), tuple(exact)
        #: Os nomes que um programa grava sozinho, como a página os escreve: expressão no modo ``VERBOSE``.
        self.generated = re.compile(generated, re.VERBOSE)
        self.captured_at, self.work, self.run, self.workers = captured_at, work, run, workers
        #: Serviços de B que pararam para a última passagem: voltam na ativação, junto com os de A.
        self.stopped_here = set(stopped_here)
        self.theirs, self.ours = Accounts(self.source), Accounts(self.target)
        #: As chaves que entram ao lado das de B: as de root aqui, e as de cada conta de pessoa na etapa que a levou. ``nobody``
        #: tem número de pessoa, mora em ``/`` e não é levado.
        homes = {row[5].rstrip('/') for name, row in self.theirs.people().items() if name in self.ours.users and len(row) > 5}
        self.keys = {ROOT_KEYS} | {packages.resolved(home + KEYS) for home in homes if home}
        #: Arquivos soltos que ficam com a versão de B, e caminhos em que o rótulo do SELinux de A não vale em B.
        self.kept, self.default_label, self.accounts_set = [], set(), []
        self.seen, self.marks, self.kept_before = {}, {}, frozenset()
        #: O que esta cópia pôs em B, mesmo numa tentativa que caiu: não é arquivo da imagem.
        self.written = set()
        #: Caminhos cujo dono, grupo ou acesso em A é um número que em B é de outra conta.
        self.reowned = set()

    def place(self, path):
        """Onde o caminho de A fica em B."""
        return (self.work + '/held' if STARTS_WORK.fullmatch(path) else self.target) + path

    def each(self, pool, action, items):
        """Em lotes: um pedido por arquivo, todos de uma vez, não caberia na memória de um servidor pequeno."""
        for at in range(0, len(items), BATCH):
            yield from pool.map(action, items[at:at + BATCH])

    # ── O que há em A ──

    def wanted(self, path, entry):
        """Falso para o que o pacote entrega como está, para o que um programa grava sozinho, para swap e para soquete."""
        if entry.kind == 'socket' or path in self.exclude or NOT_KEPT.fullmatch(path):
            return False
        if entry.kind not in ('file', 'link'):
            return True
        if path in self.keys or self.generated.fullmatch(path):
            return False
        package = self.packages.package_of(path)
        if package is not None and self.packages.delivered(path, os.lstat(self.source + path), package):
            return False
        return entry.kind == 'link' or not is_swap(self.source + path, entry.size)

    def listing(self, folder):
        with os.scandir(self.source + folder) as entries:
            paths = [folder.rstrip('/') + '/' + entry.name for entry in entries if entry.name != 'lost+found']
        found = [(path, look(self.source + path)) for path in paths]
        return [(path, entry) for path, entry in found if self.wanted(path, entry) and not self.already_in_image(path, entry)]

    def scan(self, pool):
        found, level = self.empty_folders(), []
        for path in dict.fromkeys(self.folders + self.files):
            entry = look_if_there(self.source + path)
            if entry is None or not self.wanted(path, entry) or self.already_in_image(path, entry):
                continue
            found.update(self.missing_parents(path))
            found[path] = entry
            if entry.kind == 'folder':
                level.append(path)
        while level:
            below = []
            for children in self.each(pool, self.listing, level):
                for path, entry in children:
                    if path not in found:
                        found[path] = entry
                        if entry.kind == 'folder':
                            below.append(path)
            level = below
            if len(found) > MAX_ENTRIES:
                raise CopyRefused('too_many_files', 'The system disk keeps more than %d files outside the packages. Move the '
                                  'largest folder to a data disk' % MAX_ENTRIES)
        return found

    def already_in_image(self, path, entry):
        """Arquivo solto que B já tem fica como está, menos o de um pacote que A alterou e a imagem não: é o que o rpm preserva
        ao atualizar um servidor. Em ``/usr`` ele é parte do programa, e vale a versão da imagem. Nas pastas do cliente vale
        sempre o de A."""
        loose = any(path == top or path.startswith(top + '/') for top in self.files)
        if not loose or entry.kind == 'folder' or path in self.written or not os.path.lexists(self.target + path):
            return False
        if path not in self.kept_before and not path.startswith('/usr/') and self.packages.package_of(path) is not None:
            ours = self.image().package_of(path)
            if ours is not None and self.image().delivered(path, os.lstat(self.target + path), ours):
                return False
        self.kept.append(path)
        return True

    def empty_folders(self):
        """As pastas de log e cache que B não tem, e os links para pasta que há nelas."""
        found = {}
        for top in self.empty:
            for folder, names, _ in os.walk(self.source + top):
                inside = folder[len(self.source):]
                names[:] = [name for name in names if inside + '/' + name not in self.exclude
                            and not NOT_KEPT.fullmatch(inside + '/' + name)]
                for path in [inside] + [inside + '/' + name for name in names]:
                    if path in self.written or not os.path.lexists(self.target + path):
                        found.update(self.missing_parents(path))
                        found[path] = look(self.source + path)
        return found

    def missing_parents(self, path):
        """As pastas acima dele que B não tem, para nascerem com o dono e a permissão de A."""
        parents, folder = {}, os.path.dirname(path)
        while folder != '/' and (folder in self.written or not os.path.isdir(self.target + folder)):
            entry = look(self.source + folder)
            if entry.kind == 'folder':
                parents[folder] = entry
            folder = os.path.dirname(folder)
        return parents

    # ── Contas ──

    def bring_accounts(self, found):
        """Cria em B as contas de sistema que só A tem, porque a configuração de um programa pode citar qualquer uma, e põe as que
        B já tem nos grupos em que estavam em A. A conta de pessoa já veio antes, com os grupos dela."""
        programs = set(self.theirs.users).difference(self.theirs.people())
        users, system = programs.difference(self.ours.users), programs.intersection(self.ours.users)
        member = {}
        for group, row in self.theirs.groups.items():
            for name in (users | system).intersection(row[3].split(',')) - self.ours.members(group):
                member.setdefault(name, []).append(group)
        groups = {self.theirs.group_name.get(gid) for gid in {entry.gid for entry in found.values()}}
        groups |= {self.theirs.group_name.get(int(self.theirs.users[name][3])) for name in users}.union(*member.values())
        for name in sorted(name for name in groups if name and name not in self.ours.groups):
            gid = int(self.theirs.groups[name][2])
            self.account(['groupadd', '-r'] + (['-g', str(gid)] if gid not in self.ours.group_name else []) + ['--', name])
        for name in sorted(users):
            _, _, uid, gid, about, home, shell = (self.theirs.users[name] + [''] * 7)[:7]
            primary = self.theirs.group_name.get(int(gid))
            self.account(['useradd', '-r', '-M', '-N', '-d', home or '/', '-s', shell or '/sbin/nologin', '-c', about]
                         + (['-u', uid] if int(uid) not in self.ours.user_name else [])
                         + (['-g', primary] if primary else []) + ['--', name])
        for name in sorted(member):
            self.account(['usermod', '-a', '-G', ','.join(sorted(member[name])), '--', name])

    def account(self, argv):
        code, _, error = self.run(argv)
        if code:
            raise CopyRefused('account_not_created', 'The account %s of the source could not be set on the new server: %s'
                              % (argv[-1], error.strip()))
        self.accounts_set.append(argv[-1])
        self.ours.read()

    def uid(self, number):
        """O número da mesma conta em B. Quando B não a tem, o de A, ou ``None`` se em B ele já é de outra."""
        row = self.ours.users.get(self.theirs.user_name.get(number))
        return int(row[2]) if row else None if number in self.ours.user_name else number

    def gid(self, number):
        row = self.ours.groups.get(self.theirs.group_name.get(number))
        return int(row[2]) if row else None if number in self.ours.group_name else number

    def owner(self, path, entry):
        """Dono e grupo em B. O arquivo sem conta fica com root: não pode passar a ser de quem tem aquele número em B."""
        found = [self.uid(entry.uid), self.gid(entry.gid)]
        if None in found:
            self.reowned.add(path)
        return [number or 0 for number in found]

    def require_owners(self, found):
        """O programa que roda com os direitos do dono não pode trocar de dono."""
        for path, entry in sorted(found.items()):
            with_rights = entry.kind == 'file' and entry.mode & (stat.S_ISUID | stat.S_ISGID)
            if with_rights and None in (self.uid(entry.uid), self.gid(entry.gid)):
                raise CopyRefused('owner_unknown', '%s runs with the rights of its owner, %d:%d, who has no account on the '
                                  'source, and the new server has another account with that number. Change the owner of the '
                                  'file, or remove it, and start again' % (path, entry.uid, entry.gid))

    # ── Dono, permissão e atributos ──

    def carried_attributes(self, path):
        """Os atributos de A. A ACL guarda números de conta: vão os da mesma conta em B, e sai a linha do que lá é de outra."""
        found = attributes_of(self.source + path)
        if UNLABELED in found.get(LABEL, b''):
            del found[LABEL]
        for name in ACLS:
            value = found.get(name)
            if value is not None:
                rows = [struct.unpack('<HHI', value[at:at + 8]) for at in range(4, len(value), 8)]
                ours_of = {ACL_USER: self.uid, ACL_GROUP: self.gid}
                ours = [(tag, allowed, ours_of.get(tag, int)(number)) for tag, allowed, number in rows]
                if any(number is None for _, _, number in ours):
                    self.reowned.add(path)
                found[name] = value[:4] + b''.join(struct.pack('<HHI', *row) for row in ours if row[2] is not None)
        return found

    def dress(self, path, entry, place):
        """Nesta ordem: mudar o dono apaga a capacidade do arquivo, e escrever muda a data."""
        os.chown(place, *self.owner(path, entry), follow_symlinks=False)
        if entry.kind != 'link':
            os.chmod(place, entry.mode)
        carried = self.carried_attributes(path)
        for name in set(attributes_of(place)) - set(carried) - {LABEL}:
            os.removexattr(place, name, follow_symlinks=False)
        if LABEL not in carried:
            self.default_label.add(path)
        for name, value in carried.items():
            try:
                os.setxattr(place, name, value, follow_symlinks=False)
            except OSError as error:
                if name != LABEL or error.errno not in (errno.EINVAL, errno.ENOTSUP):
                    raise
                self.default_label.add(path)
        os.utime(place, ns=(entry.mtime, entry.mtime), follow_symlinks=False)

    def add_root_keys(self):
        """Acrescenta em B as chaves de root que só A tem."""
        try:
            with open(self.source + ROOT_KEYS, encoding='utf-8', errors='surrogateescape') as handle:
                theirs = [line for line in handle.read().splitlines() if line.strip()]
        except FileNotFoundError:
            return
        place = self.target + ROOT_KEYS
        os.makedirs(os.path.dirname(place), mode=0o700, exist_ok=True)
        with open(os.open(place, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'r+', encoding='utf-8',
                  errors='surrogateescape') as handle:
            ours = handle.read()
            missing = [line for line in theirs if line not in ours.splitlines()]
            handle.write(('\n' if missing and ours and not ours.endswith('\n') else '') + ''.join(line + '\n' for line in missing))

    # ── Escrita ──

    def make_folder(self, path):
        place = self.place(path)
        present = look_if_there(place)
        if present is not None and present.kind != 'folder':
            os.unlink(place)
        os.makedirs(place, mode=0o700, exist_ok=True)

    def make(self, path, entry):
        """Cria um arquivo, link ou especial e devolve o que ele contém. O de B só sai quando o de A está pronto ao lado."""
        source, draft = self.source + path, self.draft(path)
        content = None
        if entry.kind == 'file':
            content = copy_content(source, draft)
        elif entry.kind == 'link':
            os.symlink(os.readlink(source), draft)
        elif entry.kind == 'pipe':
            os.mkfifo(draft, 0o600)
        else:
            os.mknod(draft, 0o600 | (stat.S_IFCHR if entry.kind == 'char' else stat.S_IFBLK), os.lstat(source).st_rdev)
        self.dress(path, entry, draft)
        self.settle(path, entry, draft)
        return self.content(source, entry.kind) if content is None else content

    def make_twin(self, path, entry, first):
        draft = self.draft(path)
        os.link(self.place(first), draft, follow_symlinks=False)
        self.settle(path, entry, draft)

    def draft_name(self, path):
        """O nome provisório de um arquivo, na pasta em que ele vai ficar. É o mesmo em toda tentativa: a seguinte o apaga."""
        return '%s/.samurai-%s' % (os.path.dirname(self.place(path)), hashlib.sha256(os.fsencode(path)).hexdigest()[:24])

    def draft(self, path):
        draft = self.draft_name(path)
        os.makedirs(os.path.dirname(draft), mode=0o700, exist_ok=True)
        if os.path.lexists(draft):
            os.unlink(draft)
        return draft

    def settle(self, path, entry, draft):
        """Troca o de B pelo de A de uma vez. Pasta com arquivo dentro nunca é apagada."""
        place = self.place(path)
        if os.path.isdir(place) and not os.path.islink(place):
            try:
                os.rmdir(place)
            except OSError:
                os.unlink(draft)
                raise CopyRefused('folder_in_the_way', '%s is a %s on the source and a folder with files on the new server'
                                  % (path, entry.kind)) from None
        os.rename(draft, place)

    def remove(self, path):
        place = self.place(path)
        if os.path.lexists(self.draft_name(path)):
            os.unlink(self.draft_name(path))
        try:
            if stat.S_ISDIR(os.lstat(place).st_mode):
                os.rmdir(place)
            else:
                os.unlink(place)
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError as error:
            # Pasta em que B guarda algo dele, ou onde há um disco montado: fica.
            if error.errno not in (errno.ENOTEMPTY, errno.EEXIST, errno.EBUSY):
                raise

    def gone(self, found):
        """O que já veio para B e A apagou, e o que sobra em B numa pasta de banco."""
        paths = self.written - set(found)
        for top in self.exact:
            for folder, folders, names in os.walk(self.target + top):
                inside = folder[len(self.target):]
                # O volume montado dentro da pasta do banco é de outra cópia: nada dele sai daqui.
                folders[:] = [name for name in folders if inside + '/' + name not in self.exclude
                              and look(folder + '/' + name).device == look(self.target + top).device]
                paths |= {path for path in (inside + '/' + name for name in names + folders)
                          if path not in found and path not in self.exclude and self.packages.package_of(path) is None}
        return sorted(paths, reverse=True)

    def require_space(self, found, paths):
        needed, free = {}, {}
        for path in paths:
            place = self.place(path)
            folder = os.path.dirname(place)
            while not os.path.isdir(folder):
                folder = os.path.dirname(folder)
            device = os.stat(folder).st_dev
            if device not in free:
                room = os.statvfs(folder)
                free[device] = room.f_bavail * room.f_frsize
            present = look_if_there(place)
            needed[device] = needed.get(device, 0) + found[path].used - (present.used if present else 0)
        for device, size in needed.items():
            if size > 0 and size + RESERVE_BYTES > free[device]:
                raise CopyRefused('no_space', 'The system disk of the new server has %d MiB free, and the files of the source need '
                                  '%d MiB. Choose a larger system disk for the new server'
                                  % (free[device] // BLOCK, (size + RESERVE_BYTES) // BLOCK))

    # ── Conferência ──

    @staticmethod
    def content(path, kind, forget=False):
        if kind == 'file':
            return digest_of(path, forget)
        if kind == 'link':
            return os.readlink(path)
        return str(os.lstat(path).st_rdev) if kind in ('char', 'block') else ''

    def mark(self, path, entry, owner, content, attributes, twin):
        """A soma de um caminho. O rótulo só entra quando o de A vale em B."""
        attributes = {name: value.hex() for name, value in attributes.items() if name != LABEL or path not in self.default_label}
        row = [path, entry.kind, entry.kind != 'link' and entry.mode, owner, entry.size, entry.mtime, content, attributes, twin]
        return hashlib.sha256(json.dumps(row, sort_keys=True).encode('ascii')).hexdigest()

    def measure(self, path, entry, content, twin):
        """Relê em B o que esta passagem escreveu. A soma do conteúdo de A é a de quando ele foi copiado."""
        place = self.place(path)
        ours = look(place)
        same_file = twin and os.path.samestat(os.lstat(place), os.lstat(self.place(twin)))
        theirs = self.mark(path, entry, self.owner(path, entry), content, self.carried_attributes(path), twin)
        there = self.mark(path, ours, [ours.uid, ours.gid], self.content(place, ours.kind, forget=True), attributes_of(place),
                          twin if same_file else None)
        return path, [theirs, theirs if theirs == there else there, content]

    @staticmethod
    def twins(found):
        """Nomes do mesmo arquivo: cada um aponta para o primeiro."""
        first, twin = {}, {}
        for path in sorted(path for path, entry in found.items() if entry.kind != 'folder' and entry.links > 1):
            name = first.setdefault((found[path].device, found[path].inode), path)
            if name != path:
                twin[path] = name
        return twin

    def total(self, side):
        measured = hashlib.sha256()
        for path in sorted(self.marks):
            measured.update(self.marks[path][side].encode('ascii'))
        return measured.hexdigest()

    # ── A passagem ──

    def settled_before(self, found):
        """Antes deste instante, pelo relógio de A, o conteúdo já estava no disco quando a foto saiu."""
        newest = max((entry.ctime for entry in found.values()), default=0)
        for folder in ('/etc', '/var/log', '/var/log/audit'):
            try:
                with os.scandir(self.source + folder) as entries:
                    newest = max([newest] + [entry.stat(follow_symlinks=False).st_ctime_ns for entry in entries])
            except OSError:
                continue
        photo = newest if self.captured_at is None else min(newest, int(self.captured_at * 10**9))
        return photo - UNSETTLED_SECONDS * 10**9

    @staticmethod
    def identity(entry):
        return [entry.kind, entry.inode, entry.size, entry.mtime, entry.ctime, entry.links]

    def unchanged(self, path, entry):
        """Igual em A desde a primeira passagem, e B ainda com o que ela escreveu."""
        before = self.seen.get(path)
        if before is None or before[0] != self.identity(entry):
            return False
        present = look_if_there(self.place(path))
        if present is None or before[1] != [present.inode, present.ctime]:
            return False
        return before[2] or self.content(self.source + path, entry.kind) == self.marks[path][2]

    def pass_over(self, stage):
        if stage == 'final':
            self.read_manifest()
            self.stopped_on_source()
        attempts = read_saved(self.work, WRITTEN) or {}
        self.written.update(self.marks, attempts.get(stage, ()))
        with ThreadPoolExecutor(self.workers) as pool:
            found = self.scan(pool)
            self.save(WRITTEN, {**attempts, stage: sorted(self.written.union(found))})
            twin = self.twins(found)
            folders = sorted(path for path, entry in found.items() if entry.kind == 'folder')
            others = sorted(path for path, entry in found.items() if entry.kind != 'folder')
            equal = dict(zip(others, self.each(pool, lambda path: self.unchanged(path, found[path]), others)))
            # Nomes do mesmo arquivo andam juntos: um mudou, todos são refeitos.
            moved = {twin.get(path, path) for path in others if not equal[path]}
            changed = [path for path in others if twin.get(path, path) in moved]
            own = [path for path in changed if path not in twin]
            kept = {path: self.marks[path] for path in others if twin.get(path, path) not in moved}
            self.reowned.intersection_update(kept)
            self.require_space(found, own)
            self.bring_accounts(found)
            self.require_owners(found)
            for path in self.gone(found):
                self.remove(path)
            for path in folders:
                self.make_folder(path)
            content = dict(zip(own, self.each(pool, lambda path: self.make(path, found[path]), own)))
            for path in (path for path in changed if path in twin):
                self.make_twin(path, found[path], twin[path])
            if '/root' in self.folders:
                self.add_root_keys()
            for path in reversed(folders):
                self.dress(path, found[path], self.place(path))
            default_labels(self.run, [self.place(path) for path in sorted(self.default_label)])
            os.sync()
            self.marks = {**kept, **dict(self.each(pool, lambda path: self.measure(
                path, found[path], content.get(twin.get(path, path), ''), twin.get(path)), folders + changed))}
        self.rebuild(changed)
        self.write_manifest(found, self.settled_before(found))
        different = [path for path in sorted(self.marks) if self.marks[path][0] != self.marks[path][1]]
        return {
            'schema_version': SCHEMA, 'stage': stage, 'files': len(others), 'bytes': sum(found[path].size for path in others
                                                                                         if path not in twin),
            'files_copied': len(changed), 'bytes_copied': sum(found[path].size for path in own), 'digest_algorithm': 'sha256',
            'source_digest': self.total(0), 'destination_digest': self.total(1), 'different': different[:20],
            'folders': self.by_folder(found, [path for path in others if path not in twin]),
            'kept_from_image': sorted(self.kept)[:MAX_TOLD], 'owner_changed': sorted(self.reowned)[:MAX_TOLD],
            'accounts': sorted(set(self.accounts_set)), 'default_labels': len(self.default_label)}

    def by_folder(self, found, paths):
        """Quanto cada pasta da página levou, medido com root."""
        listed, held = set(self.folders + self.files), {}
        for path in paths:
            top = path
            while top != '/' and top not in listed:
                top = os.path.dirname(top)
            files, size = held.get(top, (0, 0))
            held[top] = (files + 1, size + found[path].size)
        return [{'path': top, 'files': files, 'bytes': size} for top, (files, size) in sorted(held.items())]

    def rebuild(self, changed):
        for folder, command in REBUILT:
            if any(path.startswith(folder) for path in changed):
                code, _, error = self.run(list(command))
                if code:
                    raise CopyRefused('not_applied', 'The files of %s were copied, but %s failed on the new server: %s'
                                      % (folder, command[0], error.strip()))

    # ── Entre as passagens ──

    def write_manifest(self, found, settled):
        seen = {}
        for path, entry in found.items():
            if entry.kind != 'folder':
                present = look(self.place(path))
                seen[path] = [self.identity(entry), [present.inode, present.ctime], entry.ctime < settled]
        held = sorted(path for path in found if STARTS_WORK.fullmatch(path))
        self.save(MANIFEST, {
            'schema_version': SCHEMA, 'marks': self.marks, 'seen': seen, 'held': held, 'kept': self.kept,
            'services': self.source_journal().get('services'), 'stopped_here': sorted(self.stopped_here),
            'relabel': sorted(self.default_label.intersection(held)), 'reowned': sorted(self.reowned)})

    def save(self, name, document):
        place = self.work + '/' + name
        with open(place + '.new', 'w', encoding='ascii') as handle:
            json.dump(document, handle, separators=(',', ':'))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(place + '.new', place)

    def source_journal(self):
        try:
            with open(self.source + JOURNAL, encoding='utf-8') as handle:
                return json.load(handle)
        except FileNotFoundError:
            return {}

    def stopped_on_source(self):
        """A prova está na própria foto: sem os serviços de A parados, a última passagem levaria arquivo pela metade."""
        journal = self.source_journal()
        if journal.get('state') != 'HELD' or not (journal.get('services') or {}).get('stopped_at'):
            raise CopyRefused('source_not_stopped', 'The last snapshot of the source was taken while its services were running')

    def read_manifest(self):
        manifest = read_saved(self.work, MANIFEST)
        if manifest is None or manifest.get('schema_version') != SCHEMA:
            raise CopyRefused('first_pass_missing', 'The first copy of the system disk is not on the new server')
        self.marks, self.seen, self.kept_before = manifest['marks'], manifest['seen'], frozenset(manifest['kept'])
        self.stopped_here.update(manifest['stopped_here'])
        self.reowned.update(manifest['reowned'])


def default_labels(run, places):
    """Onde o rótulo de A não existe em B, ou A não tem rótulo, vale o padrão de B."""
    if not places or not os.path.exists('/sys/fs/selinux/enforce'):
        return

    def ask(argv, text=None):
        code, answer, error = run(argv, text)
        if code:
            raise CopyRefused('label_not_applied', 'SELinux labels could not be applied on the new server: %s' % error.strip())
        return answer

    odd = [place for place in places if PATTERN.search(place)]
    # O restorecon apaga o último byte do que lê, e espera que seja o separador.
    ask(['restorecon', '-F', '-0', '-f', '-'], ''.join(place + '\0' for place in places if not PATTERN.search(place)))
    for at in range(0, len(odd), LABELS_ASKED):
        names = odd[at:at + LABELS_ASKED]
        for place, label in zip(names, ask(['matchpathcon', '-n'] + names).splitlines()):
            if label != '<<none>>':
                os.setxattr(place, LABEL, label.encode('ascii') + b'\0', follow_symlinks=False)


def read_saved(work, name):
    try:
        with open(work + '/' + name, encoding='ascii') as handle:
            return json.load(handle)
    except FileNotFoundError:
        return None


def arrive(run, work=WORK, target=''):
    """Na ativação: o que esperava em B vai para o lugar. Repetir não muda nada. Devolve o que B liga: os serviços ativos em A
    quando o motor os parou, e os que pararam em B para a última passagem."""
    manifest = read_saved(work, MANIFEST)
    if manifest is None:
        raise CopyRefused('first_pass_missing', 'The files of the source system disk are not on the new server')
    for path in manifest['held']:
        waiting, place = work + '/held' + path, target + path
        entry = look_if_there(waiting)
        if entry is None:
            continue
        if entry.kind == 'folder':
            if not os.path.isdir(place):
                os.makedirs(place)
                shutil.copystat(waiting, place)
                os.chown(place, entry.uid, entry.gid)
            continue
        if os.path.lexists(place):
            os.unlink(place)
        try:
            os.rename(waiting, place)
        except OSError as error:
            if error.errno != errno.EXDEV:
                raise
            shutil.copy2(waiting, place, follow_symlinks=False)
            os.chown(place, entry.uid, entry.gid, follow_symlinks=False)
            os.unlink(waiting)
    default_labels(run, [target + path for path in manifest['relabel']])
    services = manifest['services']
    return dict(services, units=services['units'] + [unit for unit in manifest['stopped_here'] if unit not in services['units']])
