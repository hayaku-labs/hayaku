#!/usr/bin/env python3

# Copyright 2026 - Armijn Hemel
# Licensed under the terms of the Apache 2.0 license
# SPDX-License-Identifier: Apache-2.0

import datetime
import hashlib
import json
import multiprocessing
import pathlib
import re
import shutil
import string
import subprocess
import sys

# external dependencies
import click
import pygments
import pygments.lexers
import tlsh
import tree_sitter
import tree_sitter_language_pack
import yara

HAYAKU_VERSION = "0.1"

# A list of punctuation characters that are stripped around tokens,
# except the + sign (which is later only removed from the left hand
# side of the token), similar to what ScanCode Toolkit does.
STRIP_CHARS = string.punctuation.replace('+', '')

# A list of extensions for files that YARA should skip
# although (some) hashes will be computed for them.
#SKIP_EXTENSIONS = set(['.bz2', '.gz', '.lzma', '.xz', '.zip'])
SKIP_EXTENSIONS = set()

SKIP_DIRECTORIES = set(['.git'])

# Lots of encodings that the data could possibly be in. Use these
# for decoding and translating into UTF-8. This is not guaranteed
# to work and not extensive, but it is better than nothing.
ENCODINGS = ['utf-8', 'latin-1', 'euc_jp', 'euc_jis_2004',
             'jisx0213', 'iso2022_jp', 'iso2022_jp_1',
             'iso2022_jp_2', 'iso2022_jp_2004', 'iso2022_jp_3',
             'iso2022_jp_ext', 'iso2022_kr', 'shift_jis',
             'shift_jis_2004', 'shift_jisx0213']

REMOVE_CHARACTERS = ['\a', '\b', '\v', '\f', '\x01', '\x02', '\x03', '\x04',
                     '\x05', '\x06', '\x0e', '\x0f', '\x10', '\x11', '\x12',
                     '\x13', '\x14', '\x15', '\x16', '\x17', '\x18', '\x19',
                     '\x1a', '\x1b', '\x1c', '\x1d', '\x1e', '\x1f', '\x7f']

REMOVE_CHARACTERS_TABLE = str.maketrans({'\a': '', '\b': '', '\v': '',
                                         '\f': '', '\x01': '', '\x02': '',
                                         '\x03': '', '\x04': '', '\x05': '',
                                         '\x06': '', '\x0e': '', '\x0f': '',
                                         '\x10': '', '\x11': '', '\x12': '',
                                         '\x13': '', '\x14': '', '\x15': '',
                                         '\x16': '', '\x17': '', '\x18': '',
                                         '\x19': '', '\x1a': '', '\x1b': '',
                                         '\x1c': '', '\x1d': '', '\x1e': '',
                                         '\x1f': '', '\x7f': ''
                                        })

# read data in blocks of 10 MiB
READ_SIZE = 10485760

# TLSH maximum size, currently 20 MiB, can likely be reduced
TLSH_MAXIMUM = 20971520

BASE_URL="https://github.com/aboutcode-org/scancode-toolkit/tree/develop/src/licensedcode/data"


@click.group()
def app():
    pass

def report_license(report_queue, input_directory, result_directory, **kwargs):
    '''Get YARA matches and write results to a file'''
    # Collect versions of several dependencies to record in the scan
    # results, as a low quality environment. This can be used to invalidate
    # results in case there are significant updates to tools (for example
    # that fix errors).
    tool_versions = {'python': sys.version,
                     'yara': yara.__version__,
                    }

    licenses_meta = kwargs.get('licenses_meta')
    rules_meta = kwargs.get('rules_meta')
    purl = kwargs.get('purl')
    cache = kwargs.get('cache')
    verbose = kwargs.get('verbose')

    while True:
        # Grab a result from the report queue
        scan_meta, source_file, meta, matches = report_queue.get()
        if not 'file_hashes' in meta:
            report_queue.task_done()
            continue

        file_hashes = meta['file_hashes']
        file_sha256 = file_hashes['sha256']

        # First check if the file already exists.
        out_directory = result_directory / 'sha256' / file_sha256[0] / file_sha256[1] / file_sha256[2]
        report_file = out_directory / f'{file_sha256}.json'

        # If the file does not exist, or caching is disabled process all results.
        if not (cache and report_file.exists()):
            # Create a report similar to ScanCode Toolkit
            # for every single file. See README.md for the differences
            # with the regular ScanCode Toolkit reports. Every report will
            # include the type (always 'file'), the file hashes and some
            # metadata about the scan environment.
            file_report = {'hashes': file_hashes,
                            'tool': {'name': 'hayaku',
                                     'version': HAYAKU_VERSION,
                                     'dependencies': tool_versions,
                                     'scancode_git': licenses_meta['git'],
                                    },
                            'scan_date': datetime.datetime.now(datetime.UTC).isoformat(),
                          }

            if not scan_meta['success']:
                print(f"Could not process {source_file}: {scan_meta['error']['message']}",
                      file=sys.stderr)
                file_report['scan_error'] = scan_meta['error']
            elif matches:
                if verbose:
                    print(f"Match found for {source_file}")
                    sys.stdout.flush()

                # For successful matches record some more metadata about the rules
                file_report['token_sequence'] = matches[0]['meta']['sequence']
                file_report['token_overlap'] = matches[0]['meta']['overlap']

                # As multiple licenses can be found and need to be reported
                # keep track of whatever was found.
                license_detections = []

                # Store the location of the first and last bytes of the license
                # texts found so far. This range will be used to weed out the false
                # positives.
                byte_ranges = []

                # Open the file again in binary read only mode and keep a copy.
                # This is needed to eventually find the line numbers of each of the
                # licenses that were found and report them.
                with open(source_file, 'rb') as in_file:
                    license_buffer = bytearray(source_file.stat().st_size)
                    in_file.readinto(license_buffer)
                    license_buffer = license_buffer.lower()

                # Walk the results. Prefer the biggest licenses first (be greedy!).
                # This works because all the matches are exact matches.
                for license_match in sorted(matches, key=lambda x: x['meta']['size'], reverse=True):
                    match_length = license_match['meta']['size']
                    overlap = license_match['meta']['overlap']

                    # also store a local byte range for the license matches
                    # to help find if matches are continuous.
                    local_byte_range = []

                    # Walk all the matched strings to find the earliest match of the first
                    # string in the license. The strings in the generated YARA rules are sorted,
                    # but these strings could appear multiple times in a file, or even in the
                    # same license text, at different offsets. The "required phrases" could appear
                    # anywhere, so it isn't guaranteed that the reported matches are in the same
                    # order.
                    #
                    # The code below weeds out the false positives by looking to see if the
                    # offset of each instance of each string that was found is at an offset
                    # that is already covered by another license text. If it isn't found, then
                    # the byte range of the match is added to the local byte range for further
                    # processing.
                    for s in license_match['strings']:
                        for inst in s['instances']:
                            inst_offset = inst['offset']
                            if not byte_ranges:
                                # No previous license text was found, so add
                                # the data to the local byte range.
                                local_byte_range.append((inst_offset, inst_offset + inst['matched_length']))
                                continue

                            # Check the offset of each instance of the found string to
                            # the byte ranges. If it can be found skip to the next instance.
                            found = False
                            for b in byte_ranges:
                                if b[0] <= inst_offset <= b[1]:
                                    # This instance is already covered, so skip it
                                    found = True
                                    break
                            if found:
                                continue
                            local_byte_range.append((inst_offset, inst_offset + inst['matched_length']))

                    # If no local byte range was found (meaning that every token
                    # sequence of the license text was covered) then the match
                    # was a false positive.
                    if not local_byte_range:
                        continue

                    # Store the licenses that were detected. This is needed
                    # in case there are two copies of a license rule, or when
                    # there are two licenses that significantly overlap, example
                    # the license in the Ofrak Git repository.
                    detected = []

                    # Then try to consolidate the byte ranges. This works
                    # well if there are no matches outside of the expected
                    # range. If there are, then some extra juggling needs
                    # to be done, which is non-trivial.
                    new_byte_range = ()
                    sorted_local_byte_range = sorted(local_byte_range)
                    for lb_value in sorted_local_byte_range:
                        if not new_byte_range:
                            new_byte_range = lb_value
                            continue

                        # Scenarios:
                        #
                        # 1. the byte range is a continuation of a previous byte range
                        # 2. the byte range is (partially) overlapping so needs to be merged.
                        #    An example of this is the required phrases followed by the normal
                        #    strings. Because the required phrases are matched first they
                        #    could also appear first in the list.
                        # 3. the range is non-continuous. Either it is a full license text
                        #    followed by other data, or it is a false positive.
                        if lb_value[0] == new_byte_range[1] + (1 - overlap):
                            # scenario 1
                            new_byte_range = (new_byte_range[0], lb_value[1])
                        elif lb_value[0] <= new_byte_range[0] < lb_value[1]:
                            # scenario 2
                            if lb_value[1] > new_byte_range[1]:
                                new_byte_range = (lb_value[0], lb_value[1])
                            else:
                                new_byte_range = (lb_value[0], new_byte_range[1])
                        elif new_byte_range[0] <= lb_value[0] < new_byte_range[1]:
                            # scenario 2
                            if lb_value[1] > new_byte_range[1]:
                                new_byte_range = (new_byte_range[0], lb_value[1])
                        else:
                            # scenario 3
                            # Because the tuples with byte ranges are sorted it
                            # can never happen that there are gaps. There could
                            # be multiple instances, so first check if the license
                            # text so far is a complete license text. If so, add
                            # it to the list of detected licenses, otherwise skip
                            # to the next instance.
                            if new_byte_range:
                                if (new_byte_range[1] - new_byte_range[0]) == match_length:
                                    detected.append(new_byte_range)
                                    byte_ranges.append(new_byte_range)
                                new_byte_range = lb_value

                    if new_byte_range:
                        if (new_byte_range[1] - new_byte_range[0]) == match_length:
                            byte_ranges.append(new_byte_range)
                            detected.append(new_byte_range)
                        else:
                            if not detected:
                                continue

                    # Now create the actual reports for all the licenses.
                    # First get the name of the rule that matched
                    matched_rule = license_match['meta']['original']

                    # search for the license metadata of the matched rule depending on
                    # the tag recorded in the match. Each rule has an associated tag:
                    # "from_rule" (created from a ScanCode Toolkit .RULE file) or
                    # "from_license" (created from a ScanCode Toolkit .LICENSE file)
                    if 'from_rule' in license_match['tags']:
                        # Rules need a double lookup: first the key in the rules metadata
                        # and then the corresponding license information in the license
                        # JSON metadata.
                        license_for_rule = rules_meta['rules'][matched_rule]['license_expression']

                        original_rule = f'{matched_rule}.RULE'
                        rule_url = f"{BASE_URL}/rules/{original_rule}"

                        # Some extra parsing might be needed as in the case of an AND
                        # or OR there are actually multiple licenses that need to be looked
                        # up and that need to be AND'ed or OR'ed together back again to
                        # emulate license_expression_spdx from the ScanCode Toolkit report.
                        #
                        # These can be quite difficult, example:
                        #
                        # (us-govt-public-domain OR cc0-1.0) AND warranty-disclaimer AND gpl-3.0-plus

                        needs_replacing = False
                        for r in ['AND', 'OR', 'WITH']:
                            if r in license_for_rule:
                                needs_replacing = True
                                break
                        if not needs_replacing:
                            matched_license = licenses_meta['licenses'][license_for_rule]
                            license_expression_spdx = matched_license['spdx_license_key']
                        else:
                            # extract and replace. license_for_rule is a fairly simple key, so
                            # a simple regular expression can be used to extract it. Then it
                            # can be used to look up the SDPX license key, which can then be
                            # inserted, leaving the license_for_rule structure (license order
                            # and operators) intact. The assumption is that AND, OR, WITH are
                            # always uppercase and not license keys.
                            license_keys = re.findall(r'([a-z\d\-\.]+)', license_for_rule)
                            license_expression_spdx = license_for_rule
                            for l in license_keys:
                                matched_license = licenses_meta['licenses'].get(l)
                                if matched_license:
                                    license_detected = matched_license['spdx_license_key']
                                    license_expression_spdx = license_expression_spdx.replace(l, license_detected)

                        # Store file names referenced by the license match, if any, with the license
                        # detection. Referenced file names only exist for rules, not for licenses.
                        # A higher level script should merge these license detections.
                        referenced_filenames = rules_meta['rules'][matched_rule].get('referenced_filenames', [])
                    elif 'from_license' in license_match['tags']:
                        original_rule = f'{matched_rule}.LICENSE'
                        rule_url = f"{BASE_URL}/licenses/{original_rule}"

                        matched_license = licenses_meta['licenses'][matched_rule]
                        license_expression_spdx = matched_license['spdx_license_key']

                    for detected_range in detected:
                        # create the license detections for the licenses that were found.
                        license_detection = {}
                        if 'from_rule' in license_match['tags']:
                            license_detection['license_expression'] = license_for_rule
                            if referenced_filenames:
                                license_detection['referenced'] = referenced_filenames
                        elif 'from_license' in license_match['tags']:
                            license_detection['license_expression'] = matched_license['key']
                        license_detection['license_expression_spdx'] = license_expression_spdx

                        # Now try to find the line number for the match. This is a bit
                        # trickier, as the input has been "cleaned" and all newlines
                        # were removed. Although the offset is known (from the detected_range
                        # data structure) it is most likely not correct because of the removed
                        # characters. The offset from the match will never be more than the
                        # actual offset in the file.
                        #
                        # For this it is necessary to find the first string that will
                        # match. The first string can be grabbed from the rule.
                        for s in license_match['strings']:
                            if s['identifier'] != '$string1':
                                continue
                            for inst in s['instances']:
                                matched_data = inst['matched_data']
                                break

                        ofs = license_buffer.find(matched_data, detected_range[0])
                        if ofs == -1:
                            # try again, but with a smaller search string
                            while True:
                                matched_data = matched_data[:len(matched_data)//2]
                                ofs = license_buffer.find(matched_data, detected_range[0])
                                if ofs != -1:
                                    break
                                if len(matched_data) == 1:
                                    break
                        if ofs != -1:
                            num_lines = len(license_buffer[:ofs].splitlines())
                            license_detection['start_line'] = num_lines

                        # store the matched_length in words
                        license_detection['matched_length'] = license_match['meta']['words']

                        # rule identifier and rule URL
                        license_detection['rule_identifier'] = original_rule
                        license_detection['rule_url'] = rule_url

                        # finally add the license detection to the list of license detections
                        license_detections.append(license_detection)

                try:
                    file_report['license_detections'] = sorted(license_detections, key=lambda x: x['start_line'])
                except KeyError:
                    file_report['license_detections'] = license_detections
                file_report['copyrights'] = []
                file_report['holders'] = []
                file_report['authors'] = []

            # create a directory structure for the output directory if there actually are
            # results. This directory is named so there aren't potentially
            # millions of files in a single directory. Create the directories
            # on demand to save inodes (this might be an issue on some file systems.
            out_directory.mkdir(exist_ok=True, parents=True)

            # Write results as JSON.
            with open(report_file, 'w') as outfile:
                json.dump(file_report, outfile, indent=4)

        # symlink the results. These should be relative symlinks so the
        # entire directory can be deployed somewhere else without symlinks
        # breaking.
        rel_path = source_file.relative_to(input_directory)
        if rel_path.parent != '':
            (result_directory / 'purls' / purl / rel_path.parent).mkdir(parents=True, exist_ok=True)
        try:
            link_name = result_directory / 'purls' / purl / rel_path
            link_name.symlink_to(report_file.relative_to(link_name.parent, walk_up=True))
        except FileExistsError:
            pass
        report_queue.task_done()


def match_yara(scan_queue, report_queue, input_directory, result_directory, **kwargs):
    '''Match a single file with YARA rules, after optional filtering'''
    rules_file = kwargs.get('rules_file')
    comments_only = kwargs.get('comments_only')
    cache = kwargs.get('cache')
    verbose = kwargs.get('verbose')

    # supported hash algorithms from hashlib
    hash_algorithms = ['sha256']

    # load YARA rules
    rules = yara.load(rules_file)

    while True:
        source_file = scan_queue.get()
        meta = {}

        scan_meta = {}

        if verbose:
            scanning_start = datetime.datetime.now(datetime.UTC)
            print(f"{scanning_start} Scanning start {source_file}")
            sys.stdout.flush()

        # open the file, compute hashes, guess the programming
        # language and match with YARA
        try:
            with open(source_file, 'rb') as infile:
                hashes = {}
                for h in hash_algorithms:
                    hashes[h] = hashlib.new(h)

                # then read the data and compute various hashes for the file,
                # so data can be cached for later use
                file_content = b''
                bytes_processed = 0
                scanbytes = bytearray(READ_SIZE)
                bytes_read = infile.readinto(scanbytes)

                while bytes_read != 0:
                    bytes_processed += bytes_read
                    data = memoryview(scanbytes[:bytes_read])
                    for h in hashes:
                        hashes[h].update(data)
                    bytes_read = infile.readinto(scanbytes)
                    file_content += data

                hash_results = dict([(algorithm, computed_hash.hexdigest())
                    for algorithm, computed_hash in hashes.items()])

                meta['file_hashes'] = hash_results

                if cache:
                    # Reuse results instead of rescanning
                    file_sha256 = hash_results['sha256']
                    old_result = result_directory / 'sha256' / file_sha256[0] / file_sha256[1] / file_sha256[2] / f'{file_sha256}.json'
                    if old_result.exists():
                        scan_meta['success'] = True
                        report_queue.put((scan_meta, source_file, meta, []))
                        if verbose:
                            scanning_end = datetime.datetime.now(datetime.UTC)
                            print(f"{scanning_end} Scanning end {source_file}")
                            print(f"{scanning_end-scanning_start} Scan duration {source_file}")
                            sys.stdout.flush()
                        scan_queue.task_done()
                        continue

                # skip some known extensions, mostly archives
                if source_file.suffix.lower() in SKIP_EXTENSIONS:
                    if verbose:
                        scanning_end = datetime.datetime.now(datetime.UTC)
                        print(f"{scanning_end} Scanning end {source_file}")
                        print(f"{scanning_end-scanning_start} Scan duration {source_file}")
                        sys.stdout.flush()

                    scan_meta['success'] = False
                    scan_meta['error'] = {'message': 'skipped', 'reason': 'extension'}
                    report_queue.put((scan_meta, source_file, meta, []))
                    scan_queue.task_done()
                    continue

                # TODO: extract comments from files based on extension
                # and scan the comments instead as that is the most likely
                # place where license texts will be found.
                if comments_only:
                    pass

                # Clean the content, similar as for the rules.
                # Not all files are pure UTF-8 but might contain
                # characters in other charset such as latin-1, so first
                # decode properly.
                # example: busybox-1.37.0/modutils/modutils-24.c
                encoding_successful = False
                for encoding in ENCODINGS:
                    try:
                        tokens = file_content.lower().decode(encoding).split()
                        encoding_successful = True
                        content = " ".join(filter(lambda x: len(x) >= 1, map(lambda x: x.strip(STRIP_CHARS).lstrip('+'), tokens)))
                    except UnicodeDecodeError:
                        continue
                    if encoding_successful:
                        break

                if not encoding_successful:
                    scan_meta['success'] = False
                    scan_meta['error'] = {'message': 'decoding failed', 'reason': 'encoding'}
                    report_queue.put((scan_meta, source_file, meta, []))
                    scan_queue.task_done()
                    continue

                try:
                    matches = rules.match(data=content, timeout=60)
                except yara.TimeoutError:
                    scan_meta['success'] = False
                    scan_meta['error'] = {'message': 'YARA timeout error', 'reason': 'time out'}
                    report_queue.put((scan_meta, source_file, meta, []))
                    scan_queue.task_done()
                    continue

                # YARA match objects cannot be pickled, so first rework to a regular dict
                # https://github.com/VirusTotal/yara-python/issues/84
                matches_cleaned = []
                if matches:
                    for m in matches:
                        match_object = {}
                        match_object['rule'] = m.rule
                        match_object['namespace'] = m.namespace
                        match_object['tags'] = m.tags
                        match_object['meta'] = m.meta

                        matched_strings = []
                        for s in m.strings:
                            matched_string = {}
                            matched_string['identifier'] = s.identifier
                            instances = []
                            for i in s.instances:
                                instance = {}
                                instance['matched_data'] = i.matched_data
                                instance['matched_length'] = i.matched_length
                                instance['offset'] = i.offset
                                # instance['plaintext'] = i.plaintext()
                                # XOR stuff is not interesting, so skip
                                # instance['xor_key'] = i.xor_key
                                instances.append(instance)

                            matched_string['instances'] = instances
                            # XOR stuff is not interesting, so skip
                            # matched_string['is_xor'] = s.is_xor
                            matched_strings.append(matched_string)

                        match_object['strings'] = matched_strings
                        matches_cleaned.append(match_object)
                    scan_meta['success'] = True
                    report_queue.put((scan_meta, source_file, meta, matches_cleaned))
                else:
                    scan_meta['success'] = True
                    report_queue.put((scan_meta, source_file, meta, matches_cleaned))
        except PermissionError:
            scan_meta['success'] = False
            scan_meta['error'] = {'message': 'Permission Error', 'reason': 'permission'}
            report_queue.put((scan_meta, source_file, meta, []))

        if verbose:
            scanning_end = datetime.datetime.now(datetime.UTC)
            print(f"{scanning_end} Scanning end {source_file}")
            print(f"{scanning_end-scanning_start} Scan duration {source_file}")
            sys.stdout.flush()

        scan_queue.task_done()


@app.command(short_help='Scan files like ScanCode Toolkit but with YARA rules')
@click.option('--input-directory', '-i', required=True, help='Code directory to scan',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--out-directory', '-o', required=True, help='Output directory',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--rules', '-r', 'rules_file', required=True, help='compiled YARA rules file',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('-j', '--jobs', default=1, type=click.IntRange(min=1),
              help='Number of jobs running simultaneously')
@click.option('--reporting-jobs', default=1, type=click.IntRange(min=1),
              help='Number of reporting jobs running simultaneously (see README)')
@click.option('--ignore-list', help='file with paths to ignore (one per line)',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--purl', required=True, help='PURL identifier for the package')
@click.option('--cache/--no-cache', default=True, show_default=True, help='Cache old results')
@click.option('--verbose', '-v', is_flag=True)
def license_scan(input_directory, out_directory, rules_file, jobs,
         reporting_jobs, ignore_list, purl, cache, verbose):
    '''License scan a single PURL'''
    # should be a real directory
    if not input_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    if not out_directory.is_dir():
        print(f"{out_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    # try to load the rules with YARA to see if it can be succesfully loaded
    try:
        rules = yara.load(str(rules_file))
    except yara.Error as e:
        print(e, file=sys.stderr)
        sys.exit(1)

    licenses_out_directory = out_directory / 'licenses'

    # load the JSON metadata, from the same directory
    # as the YARA compiled rules
    json_directory = rules_file.parent
    if not (json_directory / 'licenses_meta.json').exists():
        print("Licenses meta data JSON not found", file=sys.stderr)
        sys.exit(1)
    if not (json_directory / 'rules_meta.json').exists():
        print("Rules meta data JSON not found", file=sys.stderr)
        sys.exit(1)

    with open(json_directory / 'licenses_meta.json') as json_file:
        licenses_meta = json.load(json_file)
    with open(json_directory / 'rules_meta.json') as json_file:
        rules_meta = json.load(json_file)

    comments_only = False

    reporting_kwargs = {'purl': purl, 'cache': cache, 'verbose': verbose,
                       'licenses_meta': licenses_meta, 'rules_meta': rules_meta}
    target_kwargs = {'comments_only': comments_only, 'rules_file': str(rules_file),
                     'cache': cache, 'verbose': verbose}

    run_processes(input_directory, licenses_out_directory, match_yara, report_license,
                  jobs, reporting_jobs, purl, target_kwargs, reporting_kwargs)


def report_symbols(report_queue, input_directory, result_directory, **kwargs):
    '''Write extracted symbols to a JSON output file'''
    purl = kwargs.get('purl')
    cache = kwargs.get('cache')
    verbose = kwargs.get('verbose')
    tool_versions = kwargs.get('tool_versions')

    while True:
        # Grab a result from the report queue
        source_file, xgettext, ctags, meta = report_queue.get()
        file_hashes = meta['file_hashes']
        file_sha256 = file_hashes['sha256']

        # First check if the file already exists.
        out_directory = result_directory / 'sha256' / file_sha256[0] / file_sha256[1] / file_sha256[2]
        report_file = out_directory / f'{file_sha256}.json'

        # If the file does not exist, or caching is disabled process all results.
        if not (cache and report_file.exists()):
            file_report = {'hashes': file_hashes,
                            'size': source_file.stat().st_size,
                            'tool': {'name': 'hayaku',
                                     'version': HAYAKU_VERSION,
                                     'dependencies': tool_versions,
                                    },
                            'scan_date': datetime.datetime.now(datetime.UTC).isoformat(),
                            'ctags': ctags,
                            'xgettext': xgettext,
                          }

            # create a directory structure for the output directory if there actually are
            # results. This directory is named so there aren't potentially
            # millions of files in a single directory. Create the directories
            # on demand to save inodes (this might be an issue on some file systems.
            out_directory.mkdir(exist_ok=True, parents=True)

            # Write results as JSON.
            with open(report_file, 'w') as outfile:
                json.dump(file_report, outfile, indent=4)

        # symlink the results. These should be relative symlinks so the
        # entire directory can be deployed somewhere else without symlinks
        # breaking.
        rel_path = source_file.relative_to(input_directory)
        if rel_path.parent != '':
            (result_directory / 'purls' / purl / rel_path.parent).mkdir(parents=True, exist_ok=True)
        try:
            link_name = result_directory / 'purls' / purl / rel_path
            link_name.symlink_to(report_file.relative_to(link_name.parent, walk_up=True))
        except FileExistsError:
            pass
        report_queue.task_done()


def get_symbols(scan_queue, report_queue, input_directory, result_directory, **kwargs):
    '''Extract symbols from source code files using ctags and xgettext'''
    comments_only = kwargs.get('comments_only')
    cache = kwargs.get('cache')
    cached_json = kwargs.get('cached_json')
    verbose = kwargs.get('verbose')

    # supported hash algorithms from hashlib
    hash_algorithms = ['sha256']
    while True:
        source_file = scan_queue.get()
        meta = {}

        scan_meta = {}

        if verbose:
            scanning_start = datetime.datetime.now(datetime.UTC)
            print(f"{scanning_start} Scanning start {source_file}")
            sys.stdout.flush()

        xgettext = []
        ctags = []

        rel_path = str(source_file.relative_to(input_directory))
        if cache and rel_path in cached_json:
            file_sha256 = cached_json[rel_path]
            meta['file_hashes'] = {'sha256': file_sha256}
        else:
            # open the file, compute hashes, guess the programming
            # language and extract symbols
            try:
                with open(source_file, 'rb') as infile:
                    hashes = {}
                    for h in hash_algorithms:
                        hashes[h] = hashlib.new(h)

                    # then read the data and compute various hashes for the file,
                    # so data can be cached for later use
                    file_content = b''
                    bytes_processed = 0
                    scanbytes = bytearray(READ_SIZE)
                    bytes_read = infile.readinto(scanbytes)

                    while bytes_read != 0:
                        bytes_processed += bytes_read
                        data = memoryview(scanbytes[:bytes_read])
                        for h in hashes:
                            hashes[h].update(data)
                        bytes_read = infile.readinto(scanbytes)
                        file_content += data

                    hash_results = dict([(algorithm, computed_hash.hexdigest())
                        for algorithm, computed_hash in hashes.items()])

                    meta['file_hashes'] = hash_results
                    file_sha256 = hash_results['sha256']
            except PermissionError:
                scan_meta['success'] = False
                scan_queue.task_done()
                continue

        if cache:
            # Reuse results instead of rescanning
            old_result = result_directory / 'sha256' / file_sha256[0] / file_sha256[1] / file_sha256[2] / f'{file_sha256}.json'
            if old_result.exists():
                scan_meta['success'] = True
                report_queue.put((source_file, xgettext, ctags, meta))
                if verbose:
                    scanning_end = datetime.datetime.now(datetime.UTC)
                    print(f"{scanning_end} Scanning end {source_file}")
                    print(f"{scanning_end-scanning_start} Scan duration {source_file}")
                    sys.stdout.flush()
                scan_queue.task_done()
                continue

        # run xgettext
        p = subprocess.Popen(['xgettext', '-a', '-o', '-', '--no-wrap', '--omit-header', source_file],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
        (stdout, stderr) = p.communicate()

        if p.returncode == 0 and stdout != b'':
            # process the output of standard out
            lines = stdout.splitlines()
            line_numbers = []
            for line in lines:
                if line.strip() == b'':
                    continue
                if line.startswith(b'#'):
                    # skip comments, hints, etc.
                    if line.startswith(b'#') and str(source_file).encode() in line:
                        line_nr = int(line.decode().rsplit(':')[-1])
                        line_numbers.append(line_nr)
                    continue
                if line.startswith(b'msgstr'):
                    line_numbers = []
                    continue
                try:
                    decoded_line = line.decode()

                    if decoded_line.startswith('msgid '):
                        msg_id = decoded_line[7:-1]
                    else:
                        msg_id = decoded_line[1:-1]

                    # this is a bit of a horrible hack
                    # https://stackoverflow.com/questions/1885181/how-to-un-escape-a-backslash-escaped-string
                    try:
                        msg_id = msg_id.encode('utf-8', 'backslashreplace').decode('unicode-escape')
                    except:
                        continue

                    # backslashes should have been replaced now so split on newlines
                    msg_ids = msg_id.splitlines()
                    for m in msg_ids:
                        for rc in REMOVE_CHARACTERS:
                            if rc in m:
                                m = m.translate(REMOVE_CHARACTERS_TABLE)

                        if m == '':
                            continue

                        # ignore whitespace-only strings
                        if re.match(r'^\s+$', m) is not None:
                            continue

                        # record a little bit more meta information
                        # such as the line the string appears in.
                        for l in line_numbers:
                            xgettext.append({'string': m, 'line': l})
                except:
                    pass

        # run ctags including the start/end line number and language, excluding
        # file-limited visibility, path and pattern (see ctags manpage).
        # This command returns lines of JSON.
        p = subprocess.Popen(['ctags', '--output-format=json', '-f', '-', '--fields=+eln-fFP', source_file],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
        (stdout, stderr) = p.communicate()

        if p.returncode == 0 and stdout != b'':
            lines = stdout.splitlines()
            for line in lines:
                try:
                    ctags_json = json.loads(line)
                except json.decoder.JSONDecodeError:
                    continue

                # clean up the JSON a bit
                del ctags_json['_type']
                ctags.append(ctags_json)

        report_queue.put((source_file, xgettext, ctags, meta))
        scan_queue.task_done()

@app.command(short_help='Extract symbols (function names, method names, strings, etc.)')
@click.option('--input-directory', '-i', required=True, help='Code directory to scan',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--out-directory', '-o', required=True, help='Output directory',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('-j', '--jobs', default=1, type=click.IntRange(min=1),
              help='Number of jobs running simultaneously')
@click.option('--reporting-jobs', default=1, type=click.IntRange(min=1),
              help='Number of reporting jobs running simultaneously (see README)')
@click.option('--ignore-list', help='file with paths to ignore (one per line)',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--purl', required=True, help='PURL identifier for the package')
@click.option('--cache/--no-cache', default=True, show_default=True, help='Cache old results')
@click.option('--json-out', type=click.File('r'), help='Read JSON cache result')
@click.option('--verbose', '-v', is_flag=True)
def extract_symbols(input_directory, out_directory, jobs,
         reporting_jobs, ignore_list, purl, cache, json_out, verbose):
    '''Extract symbols for a single PURL'''
    # should be a real directory
    if not input_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    if not out_directory.is_dir():
        print(f"{out_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    # make sure the required tools exist and that they can be succesfully run
    if shutil.which('ctags') is None:
        print("Required program ctags not found, exiting.", file=sys.stderr)
        sys.exit(1)

    cached_json = {}
    if json_out and cache:
        try:
            cached_json = json.load(json_out)
        except:
            print("Invalid cached JSON results, exiting.", file=sys.stderr)
            sys.exit(1)

    try:
        p = subprocess.Popen(['ctags', '--version'], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (outputmsg, errormsg) = p.communicate()
        if p.returncode != 0:
            print("Required program ctags cannot be run, exiting.", file=sys.stderr)
            sys.exit(1)

        ctags_re = re.search(rb'Universal Ctags ([\d\.]+)', outputmsg)
        if not ctags_re:
            print("Required program ctags is not Universal Ctags, exiting.", file=sys.stderr)
            sys.exit(1)
        ctags_version = ctags_re.groups()[0].decode()
    except:
        print("Required program ctags cannot be run, exiting.", file=sys.stderr)
        sys.exit(1)

    if shutil.which('xgettext') is None:
        print("Required program xgettext not found, exiting.", file=sys.stderr)
        sys.exit(1)

    try:
        p = subprocess.Popen(['xgettext', '-V'], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (outputmsg, errormsg) = p.communicate()

        if p.returncode != 0:
            print("Required program xgettext cannot be run, exiting.", file=sys.stderr)
            sys.exit(1)

        xgettext_re = re.search(rb'xgettext \(GNU gettext-tools\) ([\d\.]+)', outputmsg)
        if not xgettext_re:
            print("Required program xgettext is not GNU gettext-tools, exiting.", file=sys.stderr)
            sys.exit(1)
        xgettext_version = xgettext_re.groups()[0].decode()
    except:
        print("Required program xgettext cannot be run, exiting.", file=sys.stderr)
        sys.exit(1)

    tool_versions = {'python': sys.version,
                     'ctags': ctags_version,
                     'xgettext': xgettext_version,
                    }

    symbols_out_directory = out_directory / 'symbols'

    reporting_kwargs = {'cache': cache, 'purl': purl, 'verbose': verbose,
                        'tool_versions': tool_versions}

    target_kwargs = {'comments_only': False, 'cache': cache,
                     'cached_json': cached_json, 'verbose': verbose}

    run_processes(input_directory, symbols_out_directory, get_symbols, report_symbols,
                  jobs, reporting_jobs, purl, target_kwargs, reporting_kwargs)


def report_metadata(report_queue, input_directory, result_directory, **kwargs):
    '''Write extracted metadata to a JSON output file'''
    # Collect versions of several dependencies to record in the scan
    # results, as a low quality environment. This can be used to invalidate
    # results in case there are significant updates to tools (for example
    # that fix errors).
    cache = kwargs.get('cache')
    purl = kwargs.get('purl')
    verbose = kwargs.get('verbose')

    tool_versions = {'python': sys.version,
                     'pygments': pygments.__version__,
                     'tlsh': tlsh.__version__,
                    }

    while True:
        # Grab a result from the report queue
        source_file, meta = report_queue.get()
        file_hashes = meta['file_hashes']
        file_sha256 = file_hashes['sha256']

        # First check if the file already exists.
        out_directory = result_directory / 'sha256' / file_sha256[0] / file_sha256[1] / file_sha256[2]
        report_file = out_directory / f'{file_sha256}.json'

        # If the file does not exist, or caching is disabled process all results.
        if not (cache and report_file.exists()):
            file_report = {'type': 'file',
                            'hashes': file_hashes,
                            'size': source_file.stat().st_size,
                            'tool': {'name': 'hayaku',
                                     'version': HAYAKU_VERSION,
                                     'dependencies': tool_versions,
                                    },
                            'scan_date': datetime.datetime.now(datetime.UTC).isoformat(),
                          }

            # create a directory structure for the output directory if there actually are
            # results. This directory is named so there aren't potentially
            # millions of files in a single directory. Create the directories
            # on demand to save inodes (this might be an issue on some file systems.
            out_directory.mkdir(exist_ok=True, parents=True)

            # Record the programming language that pygments thinks the file was
            # written in. This is not perfect as pygments (as currently used)
            # depends on the file extension. As files could have been renamed to
            # use a different extension this data could in fact be a bit
            # non-deterministic.
            file_report['programming language'] = meta['programming_language']

            # Write results as JSON.
            with open(report_file, 'w') as outfile:
                json.dump(file_report, outfile, indent=4)

        # symlink the results. These should be relative symlinks so the
        # entire directory can be deployed somewhere else without symlinks
        # breaking.
        rel_path = source_file.relative_to(input_directory)
        if rel_path.parent != '':
            (result_directory / 'purls' / purl / rel_path.parent).mkdir(parents=True, exist_ok=True)
        try:
            link_name = result_directory / 'purls' / purl / rel_path
            link_name.symlink_to(report_file.relative_to(link_name.parent, walk_up=True))
        except FileExistsError:
            pass
        report_queue.task_done()


def get_metadata(scan_queue, report_queue, input_directory, result_directory, **kwargs):
    '''Extract symbols from source code files using ctags and xgettext'''
    # supported hash algorithms from hashlib
    hash_algorithms = ['sha256', 'sha512', 'sha3_512', 'md5', 'sha1']

    cache = kwargs.get('cache')
    verbose = kwargs.get('verbose')

    while True:
        source_file = scan_queue.get()
        meta = {}
        file_size = source_file.stat().st_size

        if verbose:
            scanning_start = datetime.datetime.now(datetime.UTC)
            print(f"{scanning_start} Scanning start {source_file}")
            sys.stdout.flush()

        # open the file, compute hashes, guess the programming
        # language and extract symbols
        try:
            with open(source_file, 'rb') as infile:
                hashes = {}
                for h in hash_algorithms:
                    hashes[h] = hashlib.new(h)

                # create a TLSH hash. TODO: tlsh doesn't make sense for
                # things like graphics or audio files.
                if file_size <= TLSH_MAXIMUM:
                    tlsh_hash = tlsh.Tlsh()

                # then read the data and compute various hashes for the file,
                # so data can be cached for later use
                file_content = b''
                bytes_processed = 0
                scanbytes = bytearray(READ_SIZE)
                bytes_read = infile.readinto(scanbytes)

                while bytes_read != 0:
                    bytes_processed += bytes_read
                    data = memoryview(scanbytes[:bytes_read])
                    for h in hashes:
                        hashes[h].update(data)
                    if file_size <= TLSH_MAXIMUM:
                        tlsh_hash.update(data.tobytes())
                    bytes_read = infile.readinto(scanbytes)
                    file_content += data

                hash_results = dict([(algorithm, computed_hash.hexdigest())
                    for algorithm, computed_hash in hashes.items()])

                if file_size <= TLSH_MAXIMUM:
                    try:
                        tlsh_hash.final()
                        hash_results['tlsh'] = tlsh_hash.hexdigest()
                    except ValueError:
                        pass

                meta['file_hashes'] = hash_results

                if cache:
                    # Reuse results instead of rescanning
                    file_sha256 = hash_results['sha256']
                    old_result = result_directory / 'sha256' / file_sha256[0] / file_sha256[1] / file_sha256[2] / f'{file_sha256}.json'
                    if old_result.exists():
                        report_queue.put((source_file, meta))
                        if verbose:
                            scanning_end = datetime.datetime.now(datetime.UTC)
                            print(f"{scanning_end} Scanning end {source_file}")
                            print(f"{scanning_end-scanning_start} Scan duration {source_file}")
                            sys.stdout.flush()
                        scan_queue.task_done()
                        continue

                programming_language = ''
                try:
                    programming_language = pygments.lexers.guess_lexer_for_filename(source_file, file_content[:1000])
                    programming_language = programming_language.name
                except pygments.util.ClassNotFound:
                    pass

                meta['programming_language'] = programming_language

                report_queue.put((source_file, meta))
        except PermissionError:
            pass

        if verbose:
            scanning_end = datetime.datetime.now(datetime.UTC)
            print(f"{scanning_end} Scanning end {source_file}")
            print(f"{scanning_end-scanning_start} Scan duration {source_file}")
            sys.stdout.flush()

        scan_queue.task_done()


@app.command(short_help='Extract metadata (hashes, file size, etc.)')
@click.option('--input-directory', '-i', required=True, help='Code directory to scan',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--out-directory', '-o', required=True, help='Output directory',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('-j', '--jobs', default=1, type=click.IntRange(min=1),
              help='Number of jobs running simultaneously')
@click.option('--reporting-jobs', default=1, type=click.IntRange(min=1),
              help='Number of reporting jobs running simultaneously (see README)')
@click.option('--ignore-list', help='file with paths to ignore (one per line)',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--purl', required=True, help='PURL identifier for the package')
@click.option('--json-out/--no-json-out', default=False, show_default=True,
              help='Write JSON cache result')
@click.option('--cache/--no-cache', default=True, show_default=True, help='Cache old results')
@click.option('--verbose', '-v', is_flag=True)
def extract_metadata(input_directory, out_directory, jobs,
         reporting_jobs, ignore_list, purl, json_out, cache, verbose):
    '''Extract metadata for a single PURL'''
    # should be a real directory
    if not input_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    if not out_directory.is_dir():
        print(f"{out_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    metadata_out_directory = out_directory / 'metadata'

    reporting_kwargs = target_kwargs = {'purl': purl, 'cache': cache, 'verbose': verbose}

    run_processes(input_directory, metadata_out_directory, get_metadata, report_metadata,
                  jobs, reporting_jobs, purl, target_kwargs, reporting_kwargs)

    # Optionally write metadata to a JSON file that can be used as a not so advanced
    # caching mechanism for some of the scans. A typical use case would be if # extracting
    # metadata is immediately followed by a license scan or another scan and there is enough
    # trust that the data hasn't been changed in the mean time.
    if json_out:
        json_out_file = metadata_out_directory / 'purls' / f'{purl}.json'
        with open(json_out_file, 'w') as out_file:
            name_to_sha256 = {}
            # walk the result tree, read JSON, store SHA256 for each path name
            purl_directory = metadata_out_directory / 'purls' / purl
            for directory, subdirectories, files in purl_directory.walk():
                for f in sorted(files):
                    rel_name = (directory / f).relative_to(purl_directory)
                    with open(directory / f, 'r') as json_file:
                        scan_json = json.load(json_file)
                        name_to_sha256[str(rel_name)] = scan_json['hashes']['sha256']
            json.dump(name_to_sha256, out_file, indent=4)

def report_parse(report_queue, input_directory, result_directory, **kwargs):
    '''Write extracted tree-sitter data to a JSON output file'''
    purl = kwargs.get('purl')
    cache = kwargs.get('cache')
    verbose = kwargs.get('verbose')

    tool_versions = {'python': sys.version,
                    }

    while True:
        # Grab a result from the report queue
        source_file, parse_result, meta = report_queue.get()
        file_hashes = meta['file_hashes']
        file_sha256 = file_hashes['sha256']

        # First check if the file already exists.
        out_directory = result_directory / 'sha256' / file_sha256[0] / file_sha256[1] / file_sha256[2]
        report_file = out_directory / f'{file_sha256}.json'

        # If the file does not exist, or caching is disabled process all results.
        if not (cache and report_file.exists()):
            file_report = {'hashes': file_hashes,
                            'size': source_file.stat().st_size,
                            'tool': {'name': 'hayaku',
                                     'version': HAYAKU_VERSION,
                                     'dependencies': tool_versions,
                                    },
                            'scan_date': datetime.datetime.now(datetime.UTC).isoformat(),
                            'parse_result': parse_result,
                          }

            # create a directory structure for the output directory if there actually are
            # results. This directory is named so there aren't potentially
            # millions of files in a single directory. Create the directories
            # on demand to save inodes (this might be an issue on some file systems.
            out_directory.mkdir(exist_ok=True, parents=True)

            # Write results as JSON.
            with open(report_file, 'w') as outfile:
                json.dump(file_report, outfile, indent=4)

        # symlink the results. These should be relative symlinks so the
        # entire directory can be deployed somewhere else without symlinks
        # breaking.
        rel_path = source_file.relative_to(input_directory)
        if rel_path.parent != '':
            (result_directory / 'purls' / purl / rel_path.parent).mkdir(parents=True, exist_ok=True)
        try:
            link_name = result_directory / 'purls' / purl / rel_path
            link_name.symlink_to(report_file.relative_to(link_name.parent, walk_up=True))
        except FileExistsError:
            pass
        report_queue.task_done()


def parse_file(scan_queue, report_queue, input_directory, result_directory, **kwargs):
    '''Parse a single file with tree-sitter'''
    cache = kwargs.get('cache')
    verbose = kwargs.get('verbose')

    # a mapping of extensions to language. This is perhaps not very
    # robust as developers can use different extensions, plus it
    # might not be reproducible if developers use different extensions
    # for the same file, but in almost all cases it will work.
    extensions_to_language = {'.c': 'c', '.h': 'c',
                              '.cc': 'cpp', '.hh': 'cpp',
                              '.dts': 'devicetree', '.dtsi': 'devicetree',
                              '.java': 'java',
                              '.js': 'javascript',
                              '.kt': 'kotlin', '.kts': 'kotlin',
                              '.lua': 'lua',
                              '.php': 'php',
                              '.pl': 'perl', 'pm': 'perl',
                              '.py': 'python',
                             }

    # supported hash algorithms from hashlib
    hash_algorithms = ['sha256']
    while True:
        source_file = scan_queue.get()
        meta = {}

        scan_meta = {}

        parse_result = []

        if verbose:
            scanning_start = datetime.datetime.now(datetime.UTC)
            print(f"{scanning_start} Scanning start {source_file}")
            sys.stdout.flush()

        # open the file, compute hashes, guess the programming
        # language and extract symbols
        try:
            with open(source_file, 'rb') as infile:
                hashes = {}
                for h in hash_algorithms:
                    hashes[h] = hashlib.new(h)

                # then read the data and compute various hashes for the file,
                # so data can be cached for later use
                file_content = b''
                bytes_processed = 0
                scanbytes = bytearray(READ_SIZE)
                bytes_read = infile.readinto(scanbytes)

                while bytes_read != 0:
                    bytes_processed += bytes_read
                    data = memoryview(scanbytes[:bytes_read])
                    for h in hashes:
                        hashes[h].update(data)
                    bytes_read = infile.readinto(scanbytes)
                    file_content += data

                hash_results = dict([(algorithm, computed_hash.hexdigest())
                    for algorithm, computed_hash in hashes.items()])

                meta['file_hashes'] = hash_results

            if cache:
                # Reuse results instead of rescanning
                file_sha256 = hash_results['sha256']
                old_result = result_directory / 'sha256' / file_sha256[0] / file_sha256[1] / file_sha256[2] / f'{file_sha256}.json'
                if old_result.exists():
                    scan_meta['success'] = True
                    report_queue.put((source_file, parse_result, meta))
                    if verbose:
                        scanning_end = datetime.datetime.now(datetime.UTC)
                        print(f"{scanning_end} Scanning end {source_file}")
                        print(f"{scanning_end-scanning_start} Scan duration {source_file}")
                        sys.stdout.flush()
                    scan_queue.task_done()
                    continue
        except PermissionError:
            scan_meta['success'] = False
            scan_queue.task_done()
            continue

        # run tree-sitter. This probably needs some more work
        # to see if recursion into the nodes is needed (example:
        # comments from ort-application-conventions.gradle.kts )
        if source_file.suffix.lower() in extensions_to_language:
            l = extensions_to_language[source_file.suffix.lower()]
            try:
                language = tree_sitter_language_pack.get_language(l)
                parser = tree_sitter.Parser(language)
                with open(source_file, 'rb') as in_file:
                    tree = parser.parse(in_file.read())
                    cursor = tree.walk()
                    for c in cursor.node.children:
                        parse_result.append({'type': c.type,
                                             'start': {'row': c.start_point.row, 'column': c.start_point.column},
                                             'end': {'row': c.end_point.row, 'column': c.end_point.column},})
                        start = c.start_point
            except tree_sitter_language_pack.LanguageNotFoundError:
                pass

        report_queue.put((source_file, parse_result, meta))
        scan_queue.task_done()

@app.command(short_help='Parse files with tree sitter')
@click.option('--input-directory', '-i', required=True, help='Code directory to scan',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--out-directory', '-o', required=True, help='Output directory',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('-j', '--jobs', default=1, type=click.IntRange(min=1),
              help='Number of jobs running simultaneously')
@click.option('--reporting-jobs', default=1, type=click.IntRange(min=1),
              help='Number of reporting jobs running simultaneously (see README)')
@click.option('--ignore-list', help='file with paths to ignore (one per line)',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--purl', required=True, help='PURL identifier for the package')
@click.option('--cache/--no-cache', default=True, show_default=True, help='Cache old results')
@click.option('--verbose', '-v', is_flag=True)
def parse_files(input_directory, out_directory, jobs,
         reporting_jobs, ignore_list, purl, cache, verbose):
    '''Parse files with tree sitter for a single PURL'''
    # should be a real directory
    if not input_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    if not out_directory.is_dir():
        print(f"{out_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    metadata_out_directory = out_directory / 'parse'

    reporting_kwargs = target_kwargs = {'purl': purl, 'cache': cache, 'verbose': verbose}

    run_processes(input_directory, metadata_out_directory, parse_file, report_parse,
                  jobs, reporting_jobs, purl, target_kwargs, reporting_kwargs)



def run_processes(input_directory, out_directory, target, report_target,
                  jobs, reporting_jobs, purl, target_kwargs, reporting_kwargs):
    '''Create queues and processes and run them'''
    # create a tree structure for the output results
    (out_directory / 'sha256').mkdir(exist_ok=True, parents=True)

    # TODO: validate and clean up the PURL before creating a directory
    (out_directory / 'purls' / purl).mkdir(exist_ok=True, parents=True)

    # create several queues, depending on the number of processes
    scan_manager = multiprocessing.Manager()

    scan_queue = scan_manager.Queue(maxsize=0)
    report_queue = scan_manager.Queue(maxsize=0)
    process_pool = []

    # Add the processes for the reporting queue.
    # For scans with many cached results run time is significantly
    # reduced when there are more reporting queues.
    for i in range(0, reporting_jobs):
        p = multiprocessing.Process(target=report_target, args=(report_queue, input_directory,
                                                         out_directory), kwargs=reporting_kwargs)
        process_pool.append(p)

    comments_only = False

    # now walk the input directory, skip unwanted
    # directories and add files to the queue
    num_files = 0
    for directory, subdirectories, files in input_directory.walk():
        for s in SKIP_DIRECTORIES:
            try:
                pos = subdirectories.index(s)
                del subdirectories[pos]
            except Exception:
                pass
        for f in files:
            # add files to the queue, except things that are not files
            # (pipe, FIFO, etc.). Symbolic links to actual files are
            # included. Probably these should not be included as such TODO
            if not (directory / f).is_file():
                continue
            scan_queue.put(directory / f)
            num_files += 1

    for i in range(0, min(jobs, num_files)):
        p = multiprocessing.Process(target=target,
                args=(scan_queue, report_queue, input_directory, out_directory),
                      kwargs=target_kwargs)
        process_pool.append(p)

    for p in process_pool:
        p.start()

    scan_queue.join()
    report_queue.join()

    # finally terminate all the processes
    for p in process_pool:
        p.terminate()


if __name__ == "__main__":
    app()
