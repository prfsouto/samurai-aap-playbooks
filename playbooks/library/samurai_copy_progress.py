#!/usr/bin/python
"""Follow a running disk copy on the candidate: its latest progress now, its whole result when it ends.

The copy runs as an Ansible async job and keeps its own log in a file. Each call waits up to ``wait_seconds`` and
returns only the records someone needs to follow the copy, so the automation event stays small whatever the disk size.
"""
import json
import os
import time

from ansible.module_utils.basic import AnsibleModule

#: Um disco pequeno termina antes do primeiro minuto: a primeira leitura sai cedo para ele também aparecer.
FIRST_REPORT_SECONDS = 10
POLL_SECONDS = 1
KEPT_FROM_START = 5
MAX_RECORDS = 40
MAX_RAW_LINES = 20
MAX_LINE = 4096


def finished_result(path):
    """The job result, or None while it runs: Ansible writes ``started`` first and replaces the file at the end."""
    try:
        with open(path, encoding='utf-8') as source:
            result = json.load(source)
    except ValueError:
        return None
    if not isinstance(result, dict) or ('started' in result and not result.get('finished')):
        return None
    return result


def _progress_key(line):
    """What an advancing record measures, or None when the line has to be kept as it is."""
    try:
        fields = json.loads(line)['fields']
        name = fields.get('event')
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    return (name, fields.get('side')) if isinstance(name, str) and name.endswith('.progress') else None


def _is_record(line):
    return line.startswith('{') and line.endswith('}')


def condense(lines):
    """Every record except the progress already overtaken; of plain text, only the end, where a crash explains itself."""
    latest, records, raw = {}, [], []
    for number, line in enumerate(lines):
        line = line.strip()[:MAX_LINE]
        if not line:
            continue
        if not _is_record(line):
            raw = (raw + [(number, line)])[-MAX_RAW_LINES:]
            continue
        key = _progress_key(line)
        if key is not None:
            latest[key] = (number, line)
            continue
        records.append((number, line))
        if len(records) > MAX_RECORDS:
            del records[KEPT_FROM_START]
    return '\n'.join(line for _, line in sorted(records + raw + list(latest.values())))


def read_log(path):
    try:
        with open(path, encoding='utf-8', errors='replace') as source:
            return condense(source)
    except IOError:
        return ''


def wait_for(path, seconds):
    """Wait for the end of the job up to ``seconds``; the first report comes sooner."""
    age = time.time() - os.stat(path).st_mtime
    deadline = time.time() + (min(FIRST_REPORT_SECONDS, seconds) if age < FIRST_REPORT_SECONDS else seconds)
    while True:
        result = finished_result(path)
        if result is not None or time.time() >= deadline:
            return result
        time.sleep(POLL_SECONDS)


def main():
    module = AnsibleModule(argument_spec={
        'results_file': {'type': 'path', 'required': True},
        'log_file': {'type': 'path', 'required': True},
        'wait_seconds': {'type': 'int', 'default': 60},
    }, supports_check_mode=True)
    results_file = module.params['results_file']
    if not os.path.exists(results_file):
        module.fail_json(msg='The copy job left no record on this server', finished=True)
    result = wait_for(results_file, module.params['wait_seconds'])
    log = read_log(module.params['log_file'])
    if result is None:
        module.exit_json(changed=False, finished=False, stderr=log)
    result.pop('invocation', None)
    result.pop('stderr_lines', None)
    result.update(finished=True, stderr=log or result.get('stderr', ''))
    module.exit_json(**result)


if __name__ == '__main__':
    main()
