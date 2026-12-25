#!/usr/bin/python
"""Move the removal of a server one step: copy its disks or, once every copy is complete, delete the server and those disks."""
from __future__ import annotations

import time
from datetime import timezone

from botocore import exceptions as aws_errors
from botocore.exceptions import BotoCoreError, ClientError

SCHEMA = "samurai.aws-disk-copies/v1"
_SERVERS = {"target": "new server", "source": "source server"}
_DISK_TAG, _START_TAG, _ATTACH_TAG = (
    "samurai_removal_volume_id", "samurai_removal_server_last_start", "samurai_removal_volume_attached_at")
_CREATION_TAG = "SamuraiExecutionId"  # gravada na instância quando ela nasce de uma troca
_DATA_COPY_TAG = "samurai_execution_id"  # gravada pela cópia de dados no disco que ela abre de uma foto da origem
_GONE = {"State": {"Name": "terminated"}}  # o servidor que a AWS não lista mais
# As outras chamadas também rodam depois da exclusão, e a recusa delas não prova que nada foi apagado.
_BEFORE_DELETING = ("GetCallerIdentity", "DescribeSnapshots", "StopInstances", "CreateSnapshot", "TerminateInstances")


class DiskCopiesRefused(RuntimeError):
    """A disk has no complete copy, or AWS differs from what the engine asked to remove."""


def _reason(cause, step, *, kept=True):
    return f"{cause}{', so nothing was deleted' if kept else ''}. {step}"


def _refuse(cause, step, *, kept=True):
    raise DiskCopiesRefused(_reason(cause, step, kept=kept))


def _pages(call, key, **params):
    rows = []
    while True:
        page = call(**params)
        rows += page.get(key) or []
        if not page.get("NextToken"):
            return rows
        params["NextToken"] = page["NextToken"]


def _by_tags(tags):
    return [{"Name": f"tag:{key}", "Values": [value]} for key, value in tags.items()]


def _wait(read):
    """Dez minutos, lendo a cada 15 s: a primeira leitura que serve, ou None."""
    for _ in range(40):
        if found := read():
            return found
        time.sleep(15)
    return None


def _server(ec2, removal):
    reservations = _pages(ec2.describe_instances, "Reservations",
                          Filters=[{"Name": "instance-id", "Values": [removal["instance_id"]]}])
    return next((row for reservation in reservations for row in reservation["Instances"]), _GONE)


def _state(server):
    return server["State"]["Name"]


def _exists(server):
    return _state(server) != "terminated"


def _tags(resource):
    return {tag["Key"]: tag["Value"] for tag in resource.get("Tags") or []}


def _require_owner(removal, resource, name, owner, *, kept):
    """Etiqueta com outro valor é de outro dono. A que falta não nega nada: a origem do cliente e os discos dela não têm nenhuma."""
    tags = _tags(resource)
    for key, (whose, expected) in owner.items():
        if tags.get(key, str(expected)) != str(expected):
            _refuse(f"{name} is tagged in AWS for another {whose} ({key} is not {expected})",
                    f"Check it in AWS, then remove the {_SERVERS[removal['side']]} again", kept=kept)


def _require_identity(removal, server):
    """O id da instância e a lista de discos vêm do mesmo pedido; a etiqueta da criação diz de que lado da troca ela é."""
    name, instance_id, kept = _SERVERS[removal["side"]], removal["instance_id"], _exists(server)
    tags, creation = _tags(server), removal["creation_id"]
    if not creation:
        _refuse("The removal arrived without the creation tag of the new server", f"Remove the {name} again", kept=kept)
    if removal["side"] == "source":
        if tags.get(_CREATION_TAG) == creation:
            _refuse(f"Instance {instance_id} is the new server of this replacement, not its source",
                    f"Check in AWS which instance is the {name}, then remove it again", kept=kept)
        _require_owner(removal, server, f"Instance {instance_id}",
                       {"SamuraiOrganizationId": ("organization", removal["organization_id"])}, kept=kept)
        return
    expected = {"SamuraiOrganizationId": str(removal["organization_id"]), _CREATION_TAG: creation, "SamuraiRole": "replacement"}
    # A AWS tira as etiquetas da instância apagada aos poucos: nela, só um valor diferente nega a identidade.
    if any(tags.get(key, None if kept else value) != value for key, value in expected.items()):
        _refuse(f"Instance {instance_id} does not have the tags of the new server of this replacement "
                f"({', '.join(f'{key}={value}' for key, value in expected.items())})",
                f"Check the instance in AWS, then remove the {name} again", kept=kept)


def _reached(ec2, removal, *states):
    """Espera o servidor chegar a um destes estados e devolve a leitura que mostrou isso, ou None."""
    def read():
        server = _server(ec2, removal)
        return server if _state(server) in states else None

    return _wait(read)


def _volumes(ec2, volume_ids):
    filters = [{"Name": "volume-id", "Values": sorted(volume_ids)}]
    return _pages(ec2.describe_volumes, "Volumes", Filters=filters) if volume_ids else []


def _temporary_disks(ec2, removal):
    """Os discos que a cópia de dados desta troca abriu das fotos da origem e deixou presos a este servidor ou soltos.

    Só repetem o que está na foto, e por isso saem sem cópia. O disco sem a prova inteira continua fora da lista.
    """
    tags = {"managed_by": "samurai-shield", "ephemeral": "true", _DATA_COPY_TAG: f"dc-{removal['execution_id']}-*"}
    rows = [row for row in _pages(ec2.describe_volumes, "Volumes", Filters=_by_tags(tags)) if row.get("SnapshotId")
            and {holder.get("InstanceId") for holder in row.get("Attachments") or []} <= {removal["instance_id"]}]
    photos = _photos(ec2, {row["SnapshotId"] for row in rows})
    return {row["VolumeId"]: row for row in rows if _of_this_organization(removal, row, photos.get(row["SnapshotId"], {}))}


def _photos(ec2, snapshot_ids):
    filters = [{"Name": "snapshot-id", "Values": sorted(snapshot_ids)}, *_by_tags({"managed_by": "samurai-shield"})]
    rows = _pages(ec2.describe_snapshots, "Snapshots", OwnerIds=["self"], Filters=filters) if snapshot_ids else []
    return {row["SnapshotId"]: row for row in rows}


def _of_this_organization(removal, disk, photo):
    """Um dos dois diz de quem é, e nenhum diz outra: a cópia de dados já gravou disco com essa etiqueta só na foto."""
    owners = {_tags(resource).get("samurai_organization_id") for resource in (disk, photo)} - {None}
    return owners == {str(removal["organization_id"])}


def _disks(ec2, removal, server, temporary=()):
    """Os discos da lista que ainda existem. Disco a mais, de outro dono, preso a outra máquina ou de outro tamanho recusa a remoção."""
    name, kept = _SERVERS[removal["side"]], _exists(server)
    sizes = {disk["volume_id"]: disk["size_gib"] for disk in removal["disks"]}
    if not sizes and kept:
        _refuse(f"The removal arrived without the disks of the {name}", f"Remove the {name} again")
    attached = {row["Ebs"]["VolumeId"] for row in server.get("BlockDeviceMappings") or []}
    if extra := sorted(attached - set(sizes) - set(temporary)):
        _refuse(f"The {name} has disks outside the list of this removal ({', '.join(extra)})",
                f"Detach them in AWS, then remove the {name} again", kept=kept)
    owner = {"samurai_organization_id": ("organization", removal["organization_id"])}
    if removal["side"] == "target":  # a origem pode ter nascido de outra troca, e os discos dela trazem a etiqueta daquela
        owner["samurai_campaign_server_execution_id"] = ("replacement", removal["execution_id"])
    rows = _volumes(ec2, sizes)
    for row in rows:
        volume_id, size = row["VolumeId"], sizes[row["VolumeId"]]
        _require_owner(removal, row, f"Disk {volume_id}", owner, kept=kept)
        holders = [item.get("InstanceId") or "another resource" for item in row.get("Attachments") or []]
        if elsewhere := [holder for holder in holders if holder != removal["instance_id"]]:
            _refuse(f"Disk {volume_id} is attached to {', '.join(elsewhere)}",
                    f"Detach it in AWS, then remove the {name} again", kept=kept)
        if row["Size"] != size:
            _refuse(f"Disk {volume_id} has {row['Size']} GiB in AWS and {size} GiB in the list of this removal",
                    f"Remove the {name} again to read its disks again", kept=kept)
    return {row["VolumeId"]: row for row in rows}


def _owner_tags(removal):
    return {"managed_by": "samurai-shield", "samurai_organization_id": str(removal["organization_id"]),
            "samurai_campaign_server_execution_id": str(removal["execution_id"]), "samurai_removal_side": removal["side"]}


def _copies(ec2, removal):
    """A cópia mais nova de cada disco feita por esta remoção, em qualquer job."""
    rows = _pages(ec2.describe_snapshots, "Snapshots", OwnerIds=["self"], Filters=_by_tags(_owner_tags(removal)))
    return {_tags(row).get(_DISK_TAG): row for row in sorted(rows, key=lambda row: row["StartTime"])}


def _utc(moment):
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if moment else None


def _last_start(server):
    """Marca do servidor na cópia: muda quando ele liga de novo. Fora da AWS ele não liga mais."""
    return _utc(server["LaunchTime"]) if _exists(server) else "gone"


def _attached_at(disk):
    """Marca do disco na cópia: muda quando alguém o tira do servidor ou o devolve."""
    return next((_utc(row["AttachTime"]) for row in disk.get("Attachments") or []), "detached")


def _started_since(copy, server):
    """Nada prova que o servidor ficou desligado desde a cópia: ele ligou de novo, ou a AWS não o lista mais."""
    start = _tags(copy).get(_START_TAG)
    if start == "gone":
        return _exists(server)
    return "LaunchTime" not in server or start != _utc(server["LaunchTime"])


def _moved_since(copy, server, disk):
    """O disco saiu do servidor desde a cópia, mesmo que tenha voltado. Ao ser apagado, o próprio servidor solta os discos."""
    return _exists(server) and (disk is None or _tags(copy).get(_ATTACH_TAG) != _attached_at(disk))


def _may_miss_changes(copy, server, disk):
    return _started_since(copy, server) or _moved_since(copy, server, disk)


def _serves(copy, wanted, disk, removal, server):
    """A cópia é deste disco e está em dia. Disco que a AWS não tem mais fica com a que existe: não há como refazer."""
    return (copy is not None and copy["State"] in ("pending", "completed") and copy["VolumeId"] == wanted["volume_id"]
            and copy["VolumeSize"] == wanted["size_gib"] and copy["OwnerId"] == removal["account_id"]
            and (disk is None or not _may_miss_changes(copy, server, disk)))


def _read(ec2, removal, server, temporary):
    """Os discos que ainda existem, as cópias desta remoção e os discos que ainda precisam de uma."""
    disks, copies = _disks(ec2, removal, server, temporary), _copies(ec2, removal)
    missing = [wanted["volume_id"] for wanted in removal["disks"] if not _serves(
        copies.get(wanted["volume_id"]), wanted, disks.get(wanted["volume_id"]), removal, server)]
    if lost := [volume_id for volume_id in missing if volume_id not in disks]:
        _refuse(f"Disk {lost[0]} is no longer in AWS and this removal has no copy of it",
                f"Remove the {_SERVERS[removal['side']]} again to read its disks again", kept=_exists(server))
    return disks, copies, missing


def _stop(ec2, removal):
    """Para o servidor e devolve a leitura que confirmou a parada."""
    if _state(_server(ec2, removal)) in ("pending", "running"):
        ec2.stop_instances(InstanceIds=[removal["instance_id"]])
    server = _reached(ec2, removal, "stopped", "terminated")
    if server is None:
        name = _SERVERS[removal["side"]]
        _refuse(f"AWS did not confirm in 10 minutes that the {name} stopped", f"Remove the {name} again in a few minutes")
    return server


def _create_copy(ec2, removal, server, disk):
    volume_id = disk["VolumeId"]
    # Todas as etiquetas na criação: a política da AWS nega gravar as de origem depois.
    tags = {**_owner_tags(removal), _DISK_TAG: volume_id, _START_TAG: _last_start(server), _ATTACH_TAG: _attached_at(disk)}
    return ec2.create_snapshot(
        VolumeId=volume_id,
        Description=f"Samurai Shield: disk {volume_id} of {removal['instance_id']}, copied before the server was removed",
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": [{"Key": key, "Value": value} for key, value in tags.items()]}],
    )["SnapshotId"]


def _copy(ec2, removal, server, disks):
    """Cria uma cópia por disco e devolve todas as desta remoção, com as novas."""
    created = {_create_copy(ec2, removal, server, disk) for disk in disks}

    def read():
        copies = _copies(ec2, removal)
        return copies if created <= {copy["SnapshotId"] for copy in copies.values()} else None

    # A AWS demora a listar a cópia recém-criada; sem esta espera, o job seguinte criaria outra.
    copies = _wait(read)
    if copies is None:
        _refuse("AWS accepted the disk copies and does not list them yet",
                f"Remove the {_SERVERS[removal['side']]} again in a few minutes", kept=_exists(server))
    return copies


def _delete_disk(ec2, removal, volume_id):
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if _code(exc) != "InvalidVolume.NotFound":
            name = _SERVERS[removal["side"]]
            _refuse(f"Every disk has a complete copy and the {name} is gone, but AWS refused to delete disk {volume_id} "
                    f"({_code(exc)})", f"Delete it in AWS, then remove the {name} again", kept=False)


def _delete_disks(ec2, removal, temporary):
    def delete_released():
        """Apaga os discos que já se soltaram e diz se não sobrou nenhum."""
        # Os temporários por último: se a remoção parar antes, a tentativa seguinte ainda os encontra e os registra.
        disks = _disks(ec2, removal, _GONE) or {row["VolumeId"]: row for row in _volumes(ec2, temporary)}
        for volume_id in [key for key, row in disks.items() if row["State"] == "available"]:
            _delete_disk(ec2, removal, volume_id)
        return not disks

    if not _wait(delete_released):
        name = _SERVERS[removal["side"]]
        _refuse(f"Every disk has a complete copy and the {name} is gone, but AWS did not confirm in 10 minutes that its disks "
                "were deleted", f"Remove the {name} again in a few minutes", kept=False)


def _deleted_with(server, removal):
    """Os discos que a AWS apaga junto com o servidor: a cópia deles não tem como ser refeita."""
    volume_ids = {row["Ebs"]["VolumeId"] for row in server.get("BlockDeviceMappings") or [] if row["Ebs"]["DeleteOnTermination"]}
    return [f"system disk {disk['volume_id']}" if disk.get("mount") == "/" else disk["volume_id"]
            for disk in removal["disks"] if disk["volume_id"] in volume_ids]


def _terminate(ec2, removal, server, copies):
    """Apaga o servidor. Sem prova de que ele ficou desligado desde as cópias, nenhum disco que ficou na AWS sai."""
    name, before = _SERVERS[removal["side"]], "stopped"
    if _exists(server):
        answer = ec2.terminate_instances(InstanceIds=[removal["instance_id"]])
        before = answer["TerminatingInstances"][0]["PreviousState"]["Name"]
    last = _reached(ec2, removal, "terminated")
    if last is None:
        _refuse(f"AWS did not confirm in 10 minutes that the {name} is gone", f"Remove the {name} again in a few minutes",
                kept=False)
    # Alguém pode ligar o servidor entre a conferência e o pedido. Encerrado ele não liga mais, e esta leitura é a definitiva.
    if before != "stopped" or any(_started_since(copy, last) for copy in copies):
        step = f"Remove the {name} again to copy the disks that are still in AWS"
        if lost := _deleted_with(server, removal):
            step += f". Deleted with the server, and the copy may miss the last changes: {', '.join(lost)}"
        _refuse(f"The {name} may have been started after its disks were copied, and AWS already removed it", step, kept=False)


def _item(wanted, copy, server, disk):
    return {"volume_id": wanted["volume_id"], "snapshot_id": copy["SnapshotId"], "device": wanted.get("device"),
            "mount": wanted.get("mount"), "size_gib": wanted["size_gib"], "state": copy["State"],
            "started_at": _utc(copy["StartTime"]), "completed_at": _utc(copy.get("CompletionTime")),
            "may_miss_last_changes": _may_miss_changes(copy, server, disk)}


def _temporary_item(disk):
    return {"volume_id": disk["VolumeId"], "snapshot_id": disk["SnapshotId"], "size_gib": disk["Size"],
            "replication_execution_id": _tags(disk)[_DATA_COPY_TAG]}


def _evidence(removal, server, disks, copies, temporary, *, ready):
    """`server`, `disks` e `temporary` são os da conferência; com `ready`, os três já saíram da AWS."""
    volume_ids = [disk["volume_id"] for disk in removal["disks"]]
    return {
        "schema": SCHEMA, "ready": ready, "organization_id": removal["organization_id"], "execution_id": removal["execution_id"],
        "side": removal["side"], "account_id": removal["account_id"], "instance_id": removal["instance_id"],
        "instance_absent": ready or not _exists(server),
        "volume_ids_absent": sorted(volume_id for volume_id in volume_ids if ready or volume_id not in disks),
        "temporary_disks_deleted": [_temporary_item(temporary[volume_id]) for volume_id in sorted(temporary)] if ready else [],
        "items": [_item(disk, copies[disk["volume_id"]], server, disks.get(disk["volume_id"])) for disk in removal["disks"]]}


def advance(ec2, removal):
    """Um passo por job: copia os discos que faltam ou, com todas as cópias completas, apaga o servidor e os discos."""
    server = _server(ec2, removal)
    _require_identity(removal, server)
    temporary = _temporary_disks(ec2, removal)
    _read(ec2, removal, server, temporary)  # o que recusa a remoção aparece antes de o servidor parar
    # A marca das cópias sai da leitura que viu o servidor parado: se ele ligar antes da cópia, ela não serve.
    server = _stop(ec2, removal)
    disks, copies, missing = _read(ec2, removal, server, temporary)
    if missing:
        copies = _copy(ec2, removal, server, [disks[volume_id] for volume_id in missing])
    ready = not missing and all(copies[wanted["volume_id"]]["State"] == "completed" for wanted in removal["disks"])
    if ready:
        _terminate(ec2, removal, server, [copies[volume_id] for volume_id in disks])
        _delete_disks(ec2, removal, temporary)
    return {"changed": bool(missing) or ready and (_exists(server) or bool(disks) or bool(temporary)),
            "cloud_cleanup": _evidence(removal, server, disks, copies, temporary, ready=ready)}


def _code(exc):
    if isinstance(exc, ClientError):
        return exc.response.get("Error", {}).get("Code") or "no code"
    return type(exc).__name__


def _transient(exc):
    """Rede, ou a AWS sem atender (HTTP 5xx, que inclui o limite de pedidos): o mesmo pedido pode dar certo depois."""
    if isinstance(exc, ClientError):
        return exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0) >= 500
    return isinstance(exc, (aws_errors.ConnectionError, aws_errors.HTTPClientError))


def _call_failure(exc, removal):
    name, operation = _SERVERS[removal["side"]], getattr(exc, "operation_name", None)
    return _reason(
        f"AWS refused {operation} ({_code(exc)})" if operation else f"The call to AWS failed ({_code(exc)})",
        f"Remove the {name} again in a few minutes" if _transient(exc)
        else f"Check the cloud credential and the server in AWS, then remove the {name} again",
        # Sem resposta da AWS ao pedido de exclusão, não dá para dizer que nada foi apagado.
        kept=operation in _BEFORE_DELETING and not _transient(exc))


def main():
    import boto3
    from ansible.module_utils.basic import AnsibleModule

    def required(kind, **options):
        return {"type": kind, "required": True, **options}

    module = AnsibleModule(argument_spec={
        "region": required("str"), "account_id": required("str"), "instance_id": required("str"),
        "organization_id": required("int"), "execution_id": required("int"), "side": required("str", choices=list(_SERVERS)),
        "creation_id": required("str"),
        "disks": required("list", elements="dict", options={
            "volume_id": required("str"), "size_gib": required("int"), "device": {"type": "str"}, "mount": {"type": "str"}}),
    })
    removal = module.params
    try:
        session = boto3.session.Session(region_name=removal["region"])
        if session.client("sts").get_caller_identity()["Account"] != removal["account_id"]:
            _refuse("The cloud credential of this removal belongs to another AWS account",
                    f"Assign the credential of the right account, then remove the {_SERVERS[removal['side']]} again")
        result = advance(session.client("ec2"), removal)
    except DiskCopiesRefused as exc:
        module.fail_json(msg=str(exc), code="DISK_COPIES_REFUSED")
    except (BotoCoreError, ClientError) as exc:
        module.fail_json(msg=_call_failure(exc, removal), code=_code(exc))
    module.exit_json(**result)


if __name__ == "__main__":
    main()
