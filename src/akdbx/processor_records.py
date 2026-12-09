"""The built-in card processor list file and its signed records.

One module for akdbx (which reads the list and writes a submission) and for
the repository's check of a submission pull request
(``tools/processor_submission.py``), so both apply the same rules. The file
``card_processors.json`` holds the listed origins and the removals. A record
that came from a signed submission keeps its time and OpenSSH signature, so
anyone can check it again later with ``ssh-keygen -Y verify``. The signed text
names only the action, the origin and the time.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone

PATH = 'src/akdbx/card_processors.json'
SUBMITTERS_PATH = 'src/akdbx/card_processor_submitters'
NAMESPACE = 'akdbx-card-processor'
MESSAGE_HEADER = 'akdbx card processor list v1'
ACTIONS = ('add', 'remove')
TIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')
SIGNATURE = re.compile(r'-----BEGIN SSH SIGNATURE-----\n[A-Za-z0-9+/=\n]{40,4000}\n-----END SSH SIGNATURE-----')
MAX_RECORDS = 256
# A submission must reach the repository soon after the user approved it.
MAX_AGE = timedelta(days=30)
CLOCK_SKEW = timedelta(minutes=10)


class RecordError(ValueError):
    pass


def _origin(value):
    from .card_processor import processor_origin
    return processor_origin(value)


def message(action, origin, when):
    """The exact signed text: the action, the origin and the time, nothing else."""
    if action not in ACTIONS or _origin(origin) != origin or not isinstance(when, str) or not TIME.fullmatch(when):
        raise RecordError('invalid submission')
    return f'{MESSAGE_HEADER}\n{action}\n{origin}\n{when}\n'.encode('ascii')


def _signed(record, stamp):
    return (isinstance(record.get(stamp), str) and TIME.fullmatch(record[stamp]) is not None
            and isinstance(record.get('signature'), str) and SIGNATURE.fullmatch(record['signature']) is not None)


def parse(text):
    """The (origins, removed) records of a list document; refuse anything malformed."""
    try:
        document = json.loads(text)
    except ValueError:
        raise RecordError('malformed card processor list') from None
    if (not isinstance(document, dict) or set(document) != {'version', 'origins', 'removed'}
            or document['version'] != 1 or not isinstance(document['origins'], list)
            or not isinstance(document['removed'], list)
            or len(document['origins']) > MAX_RECORDS or len(document['removed']) > MAX_RECORDS):
        raise RecordError('malformed card processor list')
    origins, removed = [], []
    for record in document['origins']:
        if (not isinstance(record, dict) or _origin(record.get('origin')) is None
                or set(record) not in ({'origin'}, {'origin', 'added', 'signature'})
                or (len(record) > 1 and not _signed(record, 'added'))
                or record['origin'] in [r['origin'] for r in origins]):
            raise RecordError('malformed card processor list')
        origins.append(record)
    for record in document['removed']:
        if (not isinstance(record, dict) or set(record) != {'origin', 'removed', 'signature'}
                or _origin(record['origin']) is None or not _signed(record, 'removed')
                or record['origin'] in [r['origin'] for r in removed]
                or record['origin'] in [r['origin'] for r in origins]
                and record['removed'] >= next(r for r in origins if r['origin'] == record['origin']).get('added', '')):
            raise RecordError('malformed card processor list')
        removed.append(record)
    return origins, removed


def _block(name, records, last):
    if not records:
        return [f'  "{name}": []' + ('' if last else ',')]
    lines = [f'  "{name}": [']
    lines += ['    ' + json.dumps(record) + (',' if index < len(records) - 1 else '')
              for index, record in enumerate(records)]
    return lines + ['  ]' + ('' if last else ',')]


def dumps(origins, removed):
    """The one canonical text of a list: sorted by origin, one record per line."""
    origins = sorted(origins, key=lambda r: r['origin'])
    removed = sorted(removed, key=lambda r: r['origin'])
    return '\n'.join(['{', '  "version": 1,', *_block('origins', origins, False),
                      *_block('removed', removed, True), '}']) + '\n'


def record(action, origin, when, signature):
    """A list record in its fixed key order."""
    stamp = 'added' if action == 'add' else 'removed'
    return {'origin': origin, stamp: when, 'signature': signature}


def apply(text, submission):
    """The list text after one signed submission; refuse one that cannot apply."""
    origins, removed = parse(text)
    action, origin = submission.get('action'), submission.get('origin')
    stamp = 'added' if action == 'add' else 'removed'
    when, signature = submission.get(stamp), submission.get('signature')
    message(action, origin, when)
    if set(submission) != {'action', 'origin', stamp, 'signature'} or not _signed(submission, stamp):
        raise RecordError('invalid submission')
    listed = {r['origin']: r for r in origins}
    if action == 'add':
        if origin in listed:
            raise RecordError('this processor is already on the built-in list')
        gone = next((r for r in removed if r['origin'] == origin), None)
        if gone is not None and when <= gone['removed']:
            raise RecordError('the submission is older than the removal of this processor')
        origins.append(record('add', origin, when, signature))
    else:
        if origin not in listed:
            raise RecordError('this processor is not on the built-in list')
        if when <= listed[origin].get('added', ''):
            raise RecordError('the removal is older than the addition of this processor')
        origins = [r for r in origins if r['origin'] != origin]
        removed = [r for r in removed if r['origin'] != origin] + [record('remove', origin, when, signature)]
    result = dumps(origins, removed)
    parse(result)
    return result


def change(base_text, head_text):
    """The one signed submission that turns the base list into the head list."""
    base_origins, _ = parse(base_text)
    head_origins, head_removed = parse(head_text)
    before = {r['origin'] for r in base_origins}
    after = {r['origin'] for r in head_origins}
    added, gone = after - before, before - after
    if len(added) + len(gone) != 1:
        raise RecordError('a submission adds or removes exactly one processor')
    if added:
        [origin] = added
        entry = next(r for r in head_origins if r['origin'] == origin)
        if set(entry) != {'origin', 'added', 'signature'}:
            raise RecordError('an added processor needs its signed record')
        submission = {'action': 'add', 'origin': origin, 'added': entry['added'], 'signature': entry['signature']}
    else:
        [origin] = gone
        entry = next((r for r in head_removed if r['origin'] == origin), None)
        if entry is None:
            raise RecordError('a removed processor needs its signed removal record')
        submission = {'action': 'remove', 'origin': origin, 'removed': entry['removed'],
                      'signature': entry['signature']}
    if apply(base_text, submission) != head_text:
        raise RecordError('the list file must change only by the one signed record, in the canonical format')
    return submission


def ssh_verify(submitters_text, data, signature):
    """The principal whose trusted key made ``signature`` over ``data``; RecordError otherwise."""
    with tempfile.TemporaryDirectory(prefix='akdbx-processor-') as folder:
        allowed = os.path.join(folder, 'allowed_signers')
        signed = os.path.join(folder, 'signature')
        with open(allowed, 'w', encoding='utf-8') as stream:
            stream.write(submitters_text)
        with open(signed, 'w', encoding='ascii') as stream:
            stream.write(signature + '\n')
        found = subprocess.run(['ssh-keygen', '-Y', 'find-principals', '-s', signed, '-f', allowed],
                               capture_output=True, text=True, timeout=30)
        principals = found.stdout.split() if found.returncode == 0 else []
        for principal in principals[:8]:
            checked = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', allowed, '-I', principal, '-n', NAMESPACE,
                                      '-s', signed], input=data, capture_output=True, timeout=30)
            if checked.returncode == 0:
                return principal
    raise RecordError('the signature is not from a trusted submitter key')


def check(base_text, head_text, submitters_text, now, verify=ssh_verify):
    """Every rule a submission pull request must pass; return the submission and its signer."""
    submission = change(base_text, head_text)
    stamp = 'added' if submission['action'] == 'add' else 'removed'
    when = datetime.strptime(submission[stamp], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    if when > now + CLOCK_SKEW:
        raise RecordError('the submission time is in the future')
    if when < now - MAX_AGE:
        raise RecordError('the submission is older than 30 days; send it again')
    data = message(submission['action'], submission['origin'], submission[stamp])
    signer = verify(submitters_text, data, submission['signature'])
    return submission, signer
