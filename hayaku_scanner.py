#!/usr/bin/env python3

# Copyright 2026 - Armijn Hemel
# Licensed under the terms of the Apache 2.0 license
# SPDX-License-Identifier: Apache-2.0

import datetime
import fcntl
import hashlib
import importlib.metadata
import json
import multiprocessing
import pathlib
import re
import shutil
import string
import subprocess
import sys

from importlib.metadata import version

# external dependencies
import click
import packageurl
import pygments
import pygments.lexers
import tlsh
import tree_sitter
import tree_sitter_language_pack
import yara_x

from email_validator import validate_email, EmailNotValidError

HAYAKU_VERSION = "0.1"

# A list of punctuation characters that are stripped around tokens,
# except the + sign (which is later only removed from the left hand
# side of the token), similar to what ScanCode Toolkit does.
STRIP_CHARS = string.punctuation.replace('+', '')

STRIP_CHARS_TRANSLATE = str.maketrans({x: " " for x in STRIP_CHARS})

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

SCANCODE_URL="https://github.com/aboutcode-org/scancode-toolkit/tree/develop/src/licensedcode/data"
HAYAKU_URL="https://github.com/hayaku-labs/hayaku-rules/tree/main/rules"

USE_HARDLINKS=False

@click.group()
def app():
    pass

def extract_license(scan_queue, input_directory, result_directory, **kwargs):
    '''Match a single file with YARA rules, after optional filtering'''
    rules_file = kwargs.get('rules_file')
    misc_rules_file = kwargs.get('misc_rules_file')
    comments_only = kwargs.get('comments_only')
    cache = kwargs.get('cache')
    cached_json = kwargs.get('cached_json')
    purl = kwargs.get('purl')
    verbose = kwargs.get('verbose')
    yara_x_version = version('yara-x')

    tool_versions = {'python': sys.version,
                     'yara-x': yara_x_version
                    }

    licenses_meta = kwargs.get('licenses_meta')
    rules_meta = kwargs.get('rules_meta')

    with open(rules_file, 'rb') as r:
        rules = yara_x.Rules.deserialize_from(r)

    if misc_rules_file:
        with open(misc_rules_file, 'rb') as r:
            misc_rules = yara_x.Rules.deserialize_from(r)
    else:
        misc_rules = None

    scanner = yara_x.Scanner(rules)
    scanner.set_timeout(60)

    misc_scanner = yara_x.Scanner(misc_rules)
    misc_scanner.set_timeout(60)

    while True:
        source_file = scan_queue.get()

        scan_meta = {}

        if verbose:
            scanning_start = datetime.datetime.now(datetime.UTC)
            print(f"{scanning_start} Scanning start {source_file}")
            sys.stdout.flush()

        file_content = b''

        rel_path = source_file.relative_to(input_directory)
        if cache and str(rel_path) in cached_json:
            file_sha256 = cached_json[str(rel_path)]
        else:
            # open the file and compute sha256
            try:
                with open(source_file, 'rb') as infile:
                    file_hash = hashlib.new('sha256')

                    # then read the data and compute various hashes for the file,
                    # so data can be cached for later use
                    scanbytes = bytearray(READ_SIZE)
                    bytes_read = infile.readinto(scanbytes)

                    while bytes_read != 0:
                        data = memoryview(scanbytes[:bytes_read])
                        file_hash.update(data)
                        bytes_read = infile.readinto(scanbytes)
                        file_content += data

                    file_sha256 = file_hash.hexdigest()

            except PermissionError:
                scan_meta['success'] = False
                scan_meta['error'] = {'message': 'Permission Error', 'reason': 'permission'}
                scan_queue.task_done()
                continue

        out_directory = result_directory / 'sha256' / file_sha256[0] / file_sha256[1] / file_sha256[2] / file_sha256[3]
        report_file = out_directory / f'{file_sha256}.json'

        if rel_path.parent != '':
            (result_directory / 'purls' / purl / rel_path.parent).mkdir(parents=True, exist_ok=True)

        link_name = result_directory / 'purls' / purl / rel_path
        if USE_HARDLINKS:
            # Make sure that the files are kept in sync: report_file is always
            # leading, so if it doesn't exist, then link_name should also not
            # exist. This is only true when using hardlinks.
            if not report_file.exists():
                link_name.unlink(missing_ok=True)
            if not cache:
                link_name.unlink(missing_ok=True)

        if cache and report_file.exists():
            if not link_name.exists(follow_symlinks=False):
                if USE_HARDLINKS:
                    link_name.hardlink_to(report_file)
                else:
                    link_name.symlink_to(report_file.relative_to(link_name.parent, walk_up=True))
            if verbose:
                scanning_end = datetime.datetime.now(datetime.UTC)
                print(f"{scanning_end} Scanning end {source_file}")
                print(f"{scanning_end-scanning_start} Scan duration {source_file}")
                sys.stdout.flush()
            scan_queue.task_done()
            continue

        # skip some known extensions, mostly archives
        if source_file.suffix.lower() in SKIP_EXTENSIONS:
            # TODO: log that a file was skipped
            if verbose:
                scanning_end = datetime.datetime.now(datetime.UTC)
                print(f"{scanning_end} Scanning end {source_file}")
                print(f"{scanning_end-scanning_start} Scan duration {source_file}")
                sys.stdout.flush()

            scan_meta['success'] = False
            scan_meta['error'] = {'message': 'skipped', 'reason': 'extension'}
            scan_queue.task_done()
            continue

        # In case the file content wasn't read (because the SHA256
        # was cached) read the file. This is a bit of an ugly hack
        # but it possibly saves recalculating hashes in some use cases.
        if not file_content:
            with open(source_file, 'rb') as infile:
                scanbytes = bytearray(READ_SIZE)
                bytes_read = infile.readinto(scanbytes)

                while bytes_read != 0:
                    data = memoryview(scanbytes[:bytes_read])
                    bytes_read = infile.readinto(scanbytes)
                    file_content += data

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
        # Note: offsets reported by YARA after decoding could be wrong
        # and the resulting data could be larger than the actual file.
        encoding_successful = False
        for encoding in ENCODINGS:
            try:
                tokens = file_content.lower().decode(encoding).split()
                encoding_successful = True
                content = " ".join(filter(lambda x: len(x) >= 1, map(lambda x: x.strip(STRIP_CHARS).lstrip('+'), tokens)))

                # Store a version of the data where all stripped characters have been
                # replaced by a single space, but where line endings have been preserved

                # split the lines, then clean the individual lines and remove superfluous
                # space characters, and leading '+' characters, then rejoin the lines.
                cleaned_lines = file_content.lower().decode(encoding).translate(STRIP_CHARS_TRANSLATE).splitlines()
                cleaned_content = "\n".join(map(lambda x: " ".join(map(lambda y: y.lstrip('+'), x.split())), cleaned_lines)).encode()

            except UnicodeDecodeError:
                continue
            if encoding_successful:
                break

        if not encoding_successful:
            # TODO: log that there was an error
            scan_meta['success'] = False
            scan_meta['error'] = {'message': 'decoding failed', 'reason': 'encoding'}
            scan_queue.task_done()
            continue

        # store all valid matches
        matches = []
        misc_matches = []

        scanner_data = content.encode(encoding)

        # match licenses with YARA
        try:
            # first encode the data again to avoid the reported offsets possibly
            # being larger than the original file. This happened with some TTF
            # files where the license text appears at the end of the file and
            # after decoding with he 'latin-1' encoding.
            # Example: ./drivers/video/fonts/cantoraone_regular.ttf
            # in U-Boot git 4433253ecf2041f9362a763bb6cb79960921ac7e
            matches = scanner.scan(scanner_data)
        except yara_x.TimeoutError:
            # TODO: log that there was an error
            scan_meta['success'] = False
            scan_meta['error'] = {'message': 'YARA timeout error', 'reason': 'time out'}
            scan_queue.task_done()
            continue

        # match copyrights/URLs/etc. with YARA on the *unmodified* content
        if misc_rules:
            try:
                misc_matches = misc_scanner.scan(file_content)
            except yara_x.TimeoutError:
                pass

        # Create a report similar to ScanCode Toolkit
        # for every single file. See README.md for the differences
        # with the regular ScanCode Toolkit reports. Every report will
        # include the type (always 'file'), the file hashes and some
        # metadata about the scan environment.
        file_report = {'hashes': {'sha256': file_sha256},
                        'tool': {'name': 'hayaku',
                                 'version': HAYAKU_VERSION,
                                 'dependencies': tool_versions,
                                },
                        'rules': {'git': licenses_meta['git'],
                                 'origin': licenses_meta['origin'],
                                },
                        'scan_date': datetime.datetime.now(datetime.UTC).isoformat(),
                      }

        file_report['copyrights'] = []
        file_report['holders'] = []
        file_report['authors'] = []
        file_report['emails'] = []
        file_report['urls'] = []

        if matches:
            if verbose:
                print(f"License match found for {source_file}")
                sys.stdout.flush()

            # For successful matches record some more metadata about the rules.
            # As all rules are coming from the same rule set this will be the same
            # for all the rules.
            for m in matches.matching_rules:
                meta = dict(m.metadata)
                file_report['token_sequence'] = meta['sequence']
                file_report['token_overlap'] = meta['overlap']
                break

            # As multiple licenses can be found and need to be reported
            # keep track of whatever was found.
            license_detections = []

            # Store the location of the first and last bytes of the license
            # texts found so far. This range will be used to weed out the false
            # positives.
            byte_ranges = []

            # Use the already read data to find the line numbers of each of the
            # licenses that were found and report them. As the rules are all lower
            # case characters the data needs to be converted to lower case first.
            license_buffer = file_content.lower()

            # Walk the results. Prefer the biggest licenses first (be greedy!).
            # This works because all the matches are exact matches.
            for m in sorted(matches.matching_rules, key=lambda x: dict(x.metadata)['size'], reverse=True):
                meta = dict(m.metadata)
                match_length = meta['size']
                overlap = meta['overlap']

                # also store a local byte range for the license matches
                # to help find if matches are continuous.
                local_byte_range = []

                # Walk all the matched strings to find the earliest match of the first
                # string in the license. The strings in the generated YARA rules are sorted,
                # but these strings could appear multiple times in a file, or even in the
                # same license text, at different offsets. The "required phrases" are private
                # strings and they will not be reported, so there is no concern that they
                # will mess up the results.
                #
                # The code below weeds out the false positives by looking to see if the
                # offset of each instance of each string that was found is at an offset
                # that is already covered by another license text. If it isn't found, then
                # the byte range of the match is added to the local byte range for further
                # processing.
                for p in m.patterns:
                    for inst in p.matches:
                        inst_offset = inst.offset
                        if not byte_ranges:
                            # No previous license text was found, so add
                            # the data to the local byte range.
                            local_byte_range.append((inst_offset, inst_offset + inst.length))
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
                        local_byte_range.append((inst_offset, inst_offset + inst.length))

                # If no local byte range was found (meaning that every token sequence
                # of the license text was covered) then the match was a false positive.
                if not local_byte_range:
                    continue

                # Store the licenses that were detected. This is needed in case there
                # are two copies of a license rule, or when there are two licenses that
                # significantly overlap, example the license in the Ofrak Git repository.
                detected = []

                # Then try to consolidate the byte ranges. This works well if there are
                # no matches outside of the expected range. If there are, then some extra
                # juggling needs to be done, which is non-trivial.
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
                    #    An example is when the rules were generated with overlap.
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
                        # Because the tuples with byte ranges are sorted it can never
                        # happen that there are gaps. There could be multiple instances,
                        # so first check if the license text so far is a complete license
                        # text. If so, add it to the list of detected licenses, otherwise
                        # skip to the next instance.
                        if new_byte_range:
                            if (new_byte_range[1] - new_byte_range[0]) == match_length:
                                detected.append(new_byte_range)
                                byte_ranges.append(new_byte_range)
                            new_byte_range = lb_value

                # if there are two matches that are immediately following each
                # other, then the byte range might be wrong. An example is when
                # scanning 3dslicer-1.0_4.RULE
                if new_byte_range:
                    if (new_byte_range[1] - new_byte_range[0]) == match_length:
                        byte_ranges.append(new_byte_range)
                        detected.append(new_byte_range)
                    else:
                        if not detected:
                            continue

                # Now create the actual reports for all the licenses.
                # First get the name of the rule that matched
                matched_rule = meta['original']

                # search for the license metadata of the matched rule depending on
                # the tag recorded in the match. Each rule has an associated tag:
                # "from_rule" (created from a ScanCode Toolkit .RULE file) or
                # "from_license" (created from a ScanCode Toolkit .LICENSE file)
                if 'from_rule' in m.tags:
                    # Rules need a double lookup: first the key in the rules metadata
                    # and then the corresponding license information in the license
                    # JSON metadata.
                    license_for_rule = rules_meta['rules'][matched_rule]['license_expression']

                    if meta['origin'] == 'ScanCode Toolkit':
                        original_rule = f'{matched_rule}.RULE'
                        rule_url = f"{SCANCODE_URL}/rules/{original_rule}"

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
                elif 'from_license' in m.tags:
                    if meta['origin'] == 'ScanCode Toolkit':
                        original_rule = f'{matched_rule}.LICENSE'
                        rule_url = f"{SCANCODE_URL}/licenses/{original_rule}"

                    matched_license = licenses_meta['licenses'][matched_rule]
                    license_expression_spdx = matched_license['spdx_license_key']

                for detected_range in detected:
                    # create the license detections for the licenses that were found.
                    license_detection = {}
                    if 'from_rule' in m.tags:
                        license_detection['license_expression'] = license_for_rule
                        if referenced_filenames:
                            license_detection['referenced'] = referenced_filenames
                    elif 'from_license' in m.tags:
                        license_detection['license_expression'] = matched_license['key']
                    license_detection['license_expression_spdx'] = license_expression_spdx

                    # Now try to find the line number for the match in the original data.
                    # This is a bit trickier, as the input that YARA matched on has been
                    # "cleaned" and all newlines and other special characters (such as '{}')
                    # were removed.
                    # Although the offset in the cleaned data is known (from the detected_range
                    # data structure) it is most likely not correct because of the removed
                    # characters. The offset of the match in the cleaned data will never be
                    # more than the offset in the original data, so it is a good starting point
                    # to begin a search.
                    #
                    # For this it is necessary to find the first string that has
                    # matched. The first string can be grabbed from the rule.
                    for s in m.patterns:
                        if s.identifier != '$string1':
                            continue
                        start_match = s.matches[0]
                        start_data = scanner_data[start_match.offset:start_match.offset+start_match.length]
                        break

                    # Matching is done in two steps: first a copy of cleaned data *with*
                    # line endings is used to find the correct starting line. Then
                    # license_buffer is used to find the correct byte offset in the file
                    start_offset = cleaned_content.find(start_data, detected_range[0])
                    if start_offset == -1:
                        # try again, but with a smaller search string
                        while True:
                            start_data = start_data[:len(start_data)//2]
                            start_offset = cleaned_content.find(start_data, detected_range[0])
                            if start_offset != -1:
                                break
                            if len(start_data) == 1:
                                # give up as this would just give bad results
                                break

                    if start_offset != -1:
                        # The offset of the first string is known, so determine the line
                        # where it starts. As the line number of the data that is matched
                        # should also be counted, its length is added to the offset.
                        num_lines = max(1, len(cleaned_content[:start_offset+len(start_data)].splitlines()))
                        license_detection['start_line'] = num_lines

                        # now search for the end line
                        end_string = m.patterns[-1].identifier
                        end_match = m.patterns[-1].matches[0]
                        end_data = scanner_data[end_match.offset:end_match.offset+end_match.length]
                        len_end_data = len(end_data)
                        if end_string == '$string1':
                            num_lines = max(1, len(cleaned_content[:start_offset+len(end_data)].splitlines()))
                            license_detection['end_line'] = num_lines
                        else:
                            end_offset = cleaned_content.find(end_data, start_offset)

                            if end_offset == -1:
                                # try again, but with a smaller search string
                                while True:
                                    end_data = end_data[:len(end_data)//2]
                                    end_offset = cleaned_content.find(end_data, start_offset)
                                    if end_offset != -1:
                                        break
                                    if len(end_data) == 1:
                                        # give up as this would just give bad results
                                        break

                            if end_offset != -1:
                                num_lines = max(1, len(cleaned_content[:end_offset+len_end_data].splitlines()))
                                license_detection['end_line'] = num_lines

                        # This is where things get interesting. The offset found using
                        # cleaned_content is obviously incorrect. The line where the
                        # match is found is known so it should now by fairly trivial
                        # to find the actual offset. Disable for now. TODO.
                        #license_detection['offset'] = start_offset

                    # store the number of matched words
                    license_detection['matched_words'] = meta['words']

                    # rule identifier and rule URL
                    if meta['origin'] == 'ScanCode Toolkit':
                        license_detection['rule_identifier'] = original_rule
                        license_detection['rule_url'] = rule_url

                    # finally add the license detection to the list of license detections
                    license_detections.append(license_detection)

            try:
                file_report['license_detections'] = sorted(license_detections, key=lambda x: x['start_line'])
            except KeyError:
                file_report['license_detections'] = license_detections

        if misc_matches and False:
            if verbose:
                print(f"Misc match found for {source_file}")
                sys.stdout.flush()

            # look at the tags to see what was matched to consolidate results
            misc_ranges = {}
            for m in misc_matches:
                if 'email' in m.tags:
                    # email addresses found could be overlapping
                    # example: if a file contains the e-mail address foo.bar@example.org
                    # then the reported results will be:
                    #
                    # * foo.bar@example.org
                    # * bar@example.org
                    #
                    # The results need to be post-processed to avoid overlaps
                    if 'email' not in misc_ranges:
                        misc_ranges['email'] = []
                    for s in m.strings:
                        for inst in s.instances:
                            mail_address = inst.matched_data
                            try:
                                validate_email(mail_address, check_deliverability=False)
                            except EmailNotValidError:
                                continue
                if 'url' in m.tags:
                    if 'url' not in misc_ranges:
                        misc_ranges['url'] = []
                    for s in m.strings:
                        for inst in s.instances:
                            pass
                if 'copyright' in m.tags:
                    if 'copyright' not in misc_ranges:
                        misc_ranges['copyright'] = []
                    for s in m.strings:
                        for inst in s.instances:
                            pass

        # create the output directory
        out_directory.mkdir(exist_ok=True, parents=True)

        # Write results as JSON.
        with open(report_file, 'w') as outfile:
            # TODO: test lock sanity
            fcntl.flock(outfile, fcntl.LOCK_EX)
            json.dump(file_report, outfile, indent=2)

        if not link_name.exists(follow_symlinks=False):
            if USE_HARDLINKS:
                link_name.hardlink_to(report_file)
            else:
                link_name.symlink_to(report_file.relative_to(link_name.parent, walk_up=True))
        if verbose:
            scanning_end = datetime.datetime.now(datetime.UTC)
            print(f"{scanning_end} Scanning end {source_file}")
            print(f"{scanning_end-scanning_start} Scan duration {source_file}")
            sys.stdout.flush()

        scan_queue.task_done()


@app.command(short_help='Scan files like ScanCode Toolkit but with YARA rules')
@click.option('--input-directory', '-i', required=True, help='Code directory to scan',
              type=click.Path(exists=True, path_type=pathlib.Path, file_okay=False))
@click.option('--out-directory', '-o', required=True, help='Output directory',
              type=click.Path(exists=True, path_type=pathlib.Path, file_okay=False))
@click.option('--rules', '-r', 'rules_file', required=True, help='compiled YARA rules file',
              type=click.Path(exists=True, path_type=pathlib.Path, dir_okay=False, readable=True))
#@click.option('--misc-rules', '-m', 'misc_rules_file', required=True,
@click.option('--misc-rules', '-m', 'misc_rules_file',
              help='compiled misc YARA rules file (copyright, etc)',
              type=click.Path(exists=True, path_type=pathlib.Path, dir_okay=False, readable=True))
@click.option('-j', '--jobs', default=1, type=click.IntRange(min=1),
              help='Number of jobs running simultaneously')
@click.option('--ignore-list', help='file with paths to ignore (one per line)',
              type=click.Path(exists=True, path_type=pathlib.Path, dir_okay=False, readable=True))
@click.option('--purl', required=True, help='PURL identifier for the package')
@click.option('--cache/--no-cache', default=True, show_default=True, help='Cache old results')
@click.option('--json-out', help='Read JSON cache result',
              type=click.Path(exists=True, path_type=pathlib.Path, dir_okay=False, readable=True))
@click.option('--verbose', '-v', is_flag=True)
def license_scan(input_directory, out_directory, rules_file, misc_rules_file,
         jobs, ignore_list, purl, cache, json_out, verbose):
    '''License scan a single PURL'''
    # should be a real directory
    if not input_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    if not out_directory.is_dir():
        print(f"{out_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    # try to load the rules with YARA to see if it can be
    # succesfully loaded as a sanity check.
    '''
    try:
        with open(rules_file, 'rb') as r:
            rules = yara_x.Rules.deserialize_from(r)
    except OSError as e:
        print(e, file=sys.stderr)
        sys.exit(1)
    '''

    if misc_rules_file:
        # try to load the rules with YARA to see if it can be succesfully loaded
        try:
            with open(misc_rules_file, 'rb') as r:
                misc_rules = yara_x.Rules.deserialize_from(r)
        except OSError as e:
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

    cached_json = {}
    if json_out and cache:
        try:
            with open(json_out, 'r') as j:
                cached_json = json.load(j)
        except Exception as e:
            print("Invalid cached JSON results, exiting.", file=sys.stderr)
            sys.exit(1)

    comments_only = False

    purl = cleanup_purl(purl)

    target_kwargs = {'comments_only': comments_only, 'rules_file': rules_file,
                     'misc_rules_file': misc_rules_file, 'cache': cache, 'purl': purl,
                     'verbose': verbose, 'cached_json': cached_json,
                     'licenses_meta': licenses_meta, 'rules_meta': rules_meta}

    run_processes(input_directory, licenses_out_directory, extract_license,
                  jobs, purl, target_kwargs)

def get_symbols(scan_queue, input_directory, result_directory, **kwargs):
    '''Extract symbols from source code files using ctags and xgettext'''
    comments_only = kwargs.get('comments_only')
    cache = kwargs.get('cache')
    cached_json = kwargs.get('cached_json')
    purl = kwargs.get('purl')
    verbose = kwargs.get('verbose')
    tool_versions = kwargs.get('tool_versions')

    while True:
        source_file = scan_queue.get()

        if verbose:
            scanning_start = datetime.datetime.now(datetime.UTC)
            print(f"{scanning_start} Scanning start {source_file}")
            sys.stdout.flush()

        rel_path = source_file.relative_to(input_directory)
        if cache and str(rel_path) in cached_json:
            file_sha256 = cached_json[str(rel_path)]
        else:
            # open the file, compute hashes, and extract symbols
            try:
                with open(source_file, 'rb') as infile:
                    # then read the data and the SHA256 for the file, for use
                    # in caching lookups and for correlating file results.
                    file_hash = hashlib.new('sha256')
                    scanbytes = bytearray(READ_SIZE)
                    bytes_read = infile.readinto(scanbytes)

                    while bytes_read != 0:
                        data = memoryview(scanbytes[:bytes_read])
                        file_hash.update(data)
                        bytes_read = infile.readinto(scanbytes)

                    file_sha256 = file_hash.hexdigest()
            except PermissionError:
                if verbose:
                    scanning_end = datetime.datetime.now(datetime.UTC)
                    print(f"{scanning_end} Scanning end {source_file}")
                    print(f"{scanning_end-scanning_start} Scan duration {source_file}")
                    sys.stdout.flush()
                scan_queue.task_done()
                continue

        out_directory = result_directory / 'sha256' / file_sha256[0] / file_sha256[1] / file_sha256[2] / file_sha256[3]
        report_file = out_directory / f'{file_sha256}.json'

        if rel_path.parent != '':
            (result_directory / 'purls' / purl / rel_path.parent).mkdir(parents=True, exist_ok=True)

        link_name = result_directory / 'purls' / purl / rel_path
        if USE_HARDLINKS:
            # Make sure that the files are kept in sync: report_file is always
            # leading, so if it doesn't exist, then link_name should also not
            # exist. This is only true when using hardlinks.
            if not report_file.exists():
                link_name.unlink(missing_ok=True)
            if not cache:
                link_name.unlink(missing_ok=True)

        if cache and report_file.exists():
            if not link_name.exists(follow_symlinks=False):
                if USE_HARDLINKS:
                    link_name.hardlink_to(report_file)
                else:
                    link_name.symlink_to(report_file.relative_to(link_name.parent, walk_up=True))
            if verbose:
                scanning_end = datetime.datetime.now(datetime.UTC)
                print(f"{scanning_end} Scanning end {source_file}")
                print(f"{scanning_end-scanning_start} Scan duration {source_file}")
                sys.stdout.flush()
            scan_queue.task_done()
            continue

        xgettext = []
        ctags = []

        # run xgettext
        p = subprocess.run(['xgettext', '-a', '-o', '-', '--no-wrap', '--omit-header', source_file],
                            capture_output=True)

        if p.returncode == 0 and p.stdout != b'':
            # process the output of standard out
            lines = p.stdout.splitlines()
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
        p = subprocess.run(['ctags', '--output-format=json', '-f', '-', '--fields=+eln-fFP', source_file],
                           capture_output=True)

        if p.returncode == 0 and p.stdout != b'':
            lines = p.stdout.splitlines()
            for line in lines:
                try:
                    ctags_json = json.loads(line)
                except json.decoder.JSONDecodeError:
                    continue

                # clean up the JSON a bit
                del ctags_json['_type']
                ctags.append(ctags_json)

        file_report = {'hashes': {'sha256': file_sha256},
                        'size': source_file.stat().st_size,
                        'tool': {'name': 'hayaku',
                                 'version': HAYAKU_VERSION,
                                 'dependencies': tool_versions,
                                },
                        'scan_date': datetime.datetime.now(datetime.UTC).isoformat(),
                        'symbols': ctags,
                        'strings': xgettext,
                      }

        # create the output directory
        out_directory.mkdir(exist_ok=True, parents=True)

        # Write results as JSON.
        with open(report_file, 'w') as outfile:
            # TODO: test lock sanity
            fcntl.flock(outfile, fcntl.LOCK_EX)
            json.dump(file_report, outfile, indent=2)

        if not link_name.exists(follow_symlinks=False):
            if USE_HARDLINKS:
                link_name.hardlink_to(report_file)
            else:
                link_name.symlink_to(report_file.relative_to(link_name.parent, walk_up=True))
        scan_queue.task_done()

@app.command(short_help='Extract symbols (function names, method names, strings, etc.)')
@click.option('--input-directory', '-i', required=True, help='Code directory to scan',
              type=click.Path(exists=True, path_type=pathlib.Path, file_okay=False))
@click.option('--out-directory', '-o', required=True, help='Output directory',
              type=click.Path(exists=True, path_type=pathlib.Path, file_okay=False))
@click.option('-j', '--jobs', default=1, type=click.IntRange(min=1),
              help='Number of jobs running simultaneously')
@click.option('--ignore-list', help='file with paths to ignore (one per line)',
              type=click.Path(exists=True, path_type=pathlib.Path, dir_okay=False, readable=True))
@click.option('--purl', required=True, help='PURL identifier for the package')
@click.option('--cache/--no-cache', default=True, show_default=True, help='Cache old results')
@click.option('--json-out', help='Read JSON cache result',
              type=click.Path(exists=True, path_type=pathlib.Path, dir_okay=False, readable=True))
@click.option('--verbose', '-v', is_flag=True)
def extract_symbols(input_directory, out_directory, jobs,
         ignore_list, purl, cache, json_out, verbose):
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
            with open(json_out, 'r') as j:
                cached_json = json.load(j)
        except:
            print("Invalid cached JSON results, exiting.", file=sys.stderr)
            sys.exit(1)

    try:
        p = subprocess.run(['ctags', '--version'], capture_output=True)

        if p.returncode != 0:
            print("Required program ctags cannot be run, exiting.", file=sys.stderr)
            sys.exit(1)

        ctags_re = re.search(rb'Universal Ctags ([\d\.]+)', p.stdout)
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
        p = subprocess.run(['xgettext', '-V'], capture_output=True)

        if p.returncode != 0:
            print("Required program xgettext cannot be run, exiting.", file=sys.stderr)
            sys.exit(1)

        xgettext_re = re.search(rb'xgettext \(GNU gettext-tools\) ([\d\.]+)', p.stdout)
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

    purl = cleanup_purl(purl)

    target_kwargs = {'comments_only': False, 'cache': cache,
                     'cached_json': cached_json, 'verbose': verbose,
                     'tool_versions': tool_versions, 'purl': purl}

    run_processes(input_directory, symbols_out_directory, get_symbols,
                  jobs, purl, target_kwargs)

def get_metadata(scan_queue, input_directory, result_directory, **kwargs):
    '''Extract symbols from source code files using ctags and xgettext'''
    # supported hash algorithms from hashlib
    hash_algorithms = ['sha256', 'sha512', 'sha3_512', 'md5', 'sha1']

    cache = kwargs.get('cache')
    purl = kwargs.get('purl')
    verbose = kwargs.get('verbose')

    tool_versions = {'python': sys.version,
                     'pygments': pygments.__version__,
                     'tlsh': tlsh.__version__,
                    }
    while True:
        source_file = scan_queue.get()
        meta = {}
        file_size = source_file.stat().st_size

        if verbose:
            scanning_start = datetime.datetime.now(datetime.UTC)
            print(f"{scanning_start} Scanning start {source_file}")
            sys.stdout.flush()

        rel_path = source_file.relative_to(input_directory)

        # open the file, compute hashes, guess the programming language
        try:
            with open(source_file, 'rb') as infile:
                hashes = {}
                for h in hash_algorithms:
                    hashes[h] = hashlib.new(h)

                # create a TLSH hash. TODO: tlsh doesn't make sense for
                # things like graphics or audio files.
                if file_size <= TLSH_MAXIMUM:
                    tlsh_hash = tlsh.Tlsh()

                # create a sha1_git hash, see:
                # https://git-scm.com/book/en/v2/Git-Internals-Git-Objects#_object_storage
                sha1_git = hashlib.sha1(b'blob ')
                sha1_git.update(str(file_size).encode())
                sha1_git.update(b'\0')

                # then read the data and compute various hashes for the file,
                # so data can be cached for later use
                file_content = b''
                scanbytes = bytearray(READ_SIZE)
                bytes_read = infile.readinto(scanbytes)

                while bytes_read != 0:
                    data = memoryview(scanbytes[:bytes_read])
                    for h in hashes:
                        hashes[h].update(data)
                    if file_size <= TLSH_MAXIMUM:
                        tlsh_hash.update(data.tobytes())
                    sha1_git.update(data)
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
                hash_results['sha1_git'] = sha1_git.hexdigest()

                meta['file_hashes'] = hash_results
        except PermissionError:
            if verbose:
                scanning_end = datetime.datetime.now(datetime.UTC)
                print(f"{scanning_end} Scanning end {source_file}")
                print(f"{scanning_end-scanning_start} Scan duration {source_file}")
                sys.stdout.flush()
                scan_queue.task_done()
            continue

        file_sha256 = hash_results['sha256']
        out_directory = result_directory / 'sha256' / file_sha256[0] / file_sha256[1] / file_sha256[2] / file_sha256[3]
        report_file = out_directory / f'{file_sha256}.json'

        if rel_path.parent != '':
            (result_directory / 'purls' / purl / rel_path.parent).mkdir(parents=True, exist_ok=True)

        link_name = result_directory / 'purls' / purl / rel_path
        if USE_HARDLINKS:
            # Make sure that the files are kept in sync: report_file is always
            # leading, so if it doesn't exist, then link_name should also not
            # exist. This is only true when using hardlinks.
            if not report_file.exists():
                link_name.unlink(missing_ok=True)
            if not cache:
                link_name.unlink(missing_ok=True)

        if cache and report_file.exists():
            if not link_name.exists(follow_symlinks=False):
                if USE_HARDLINKS:
                    link_name.hardlink_to(report_file)
                else:
                    link_name.symlink_to(report_file.relative_to(link_name.parent, walk_up=True))
            if verbose:
                scanning_end = datetime.datetime.now(datetime.UTC)
                print(f"{scanning_end} Scanning end {source_file}")
                print(f"{scanning_end-scanning_start} Scan duration {source_file}")
                sys.stdout.flush()
            scan_queue.task_done()
            continue

        # Record the programming language that pygments thinks the file was written
        # in. This is not perfect as pygments (as currently used) depends on the file
        # extension. As files could have been renamed to use a different extension
        # this data could in fact be a bit non-deterministic.
        programming_language = ''
        try:
            programming_language = pygments.lexers.guess_lexer_for_filename(source_file, file_content[:1000])
            programming_language = programming_language.name
        except pygments.util.ClassNotFound:
            pass

        file_report = {'type': 'file',
                        'hashes': hash_results,
                        'size': source_file.stat().st_size,
                        'tool': {'name': 'hayaku',
                                 'version': HAYAKU_VERSION,
                                 'dependencies': tool_versions,
                                },
                        'scan_date': datetime.datetime.now(datetime.UTC).isoformat(),
                        'programming language': programming_language,
                      }

        # create the output directory
        out_directory.mkdir(exist_ok=True, parents=True)

        # Write results as JSON.
        with open(report_file, 'w') as outfile:
            # TODO: test lock sanity
            fcntl.flock(outfile, fcntl.LOCK_EX)
            json.dump(file_report, outfile, indent=2)

        if verbose:
            scanning_end = datetime.datetime.now(datetime.UTC)
            print(f"{scanning_end} Scanning end {source_file}")
            print(f"{scanning_end-scanning_start} Scan duration {source_file}")
            sys.stdout.flush()

        if not link_name.exists(follow_symlinks=False):
            if USE_HARDLINKS:
                link_name.hardlink_to(report_file)
            else:
                link_name.symlink_to(report_file.relative_to(link_name.parent, walk_up=True))

        scan_queue.task_done()


@app.command(short_help='Extract metadata (hashes, file size, etc.)')
@click.option('--input-directory', '-i', required=True, help='Code directory to scan',
              type=click.Path(exists=True, path_type=pathlib.Path, file_okay=False))
@click.option('--out-directory', '-o', required=True, help='Output directory',
              type=click.Path(exists=True, path_type=pathlib.Path, file_okay=False))
@click.option('-j', '--jobs', default=1, type=click.IntRange(min=1),
              help='Number of jobs running simultaneously')
@click.option('--ignore-list', help='file with paths to ignore (one per line)',
              type=click.Path(exists=True, path_type=pathlib.Path, dir_okay=False, readable=True))
@click.option('--purl', required=True, help='PURL identifier for the package')
@click.option('--json-out/--no-json-out', default=False, show_default=True,
              help='Write JSON cache result')
@click.option('--cache/--no-cache', default=True, show_default=True, help='Cache old results')
@click.option('--verbose', '-v', is_flag=True)
def extract_metadata(input_directory, out_directory, jobs,
         ignore_list, purl, json_out, cache, verbose):
    '''Extract metadata for a single PURL'''
    # should be a real directory
    if not input_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    if not out_directory.is_dir():
        print(f"{out_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    metadata_out_directory = out_directory / 'metadata'

    purl = cleanup_purl(purl)

    target_kwargs = {'purl': purl, 'cache': cache, 'verbose': verbose}

    run_processes(input_directory, metadata_out_directory, get_metadata,
                  jobs, purl, target_kwargs)

    # Optionally write metadata to a JSON file that can be used as a not so advanced
    # caching mechanism for some of the scans. A typical use case would be if extracting
    # metadata is immediately followed by a license scan or another scan and there is enough
    # trust that the data hasn't been changed in the mean time.
    if json_out:
        json_out_file = metadata_out_directory / 'purls' / f'{purl}.json'
        with open(json_out_file, 'w') as out_file:
            name_to_sha256 = {}
            # walk the result tree, read JSON, store SHA256 for each path name
            purl_directory = metadata_out_directory / 'purls' / purl
            for directory, _, files in purl_directory.walk():
                for f in sorted(files):
                    rel_name = (directory / f).relative_to(purl_directory)
                    with open(directory / f, 'r') as json_file:
                        scan_json = json.load(json_file)
                        name_to_sha256[str(rel_name)] = scan_json['hashes']['sha256']
            json.dump(name_to_sha256, out_file, indent=2)

def parse_file(scan_queue, input_directory, result_directory, **kwargs):
    '''Parse a single file with tree-sitter'''
    cache = kwargs.get('cache')
    cached_json = kwargs.get('cached_json')
    purl = kwargs.get('purl')
    verbose = kwargs.get('verbose')

    tool_versions = {'python': sys.version,
                     'tree-sitter': importlib.metadata.version('tree_sitter'),
                    }

    # a mapping of extensions to language. This is perhaps not very robust as developers
    # can use different extensions, plus it might not be reproducible if developers use
    # different extensions for the same file, but in almost all cases it will work.
    extensions_to_language = {'.c': 'c', '.h': 'c',
                              '.cc': 'cpp', '.hh': 'cpp',
                              '.cs': 'csharp',
                              '.dts': 'devicetree', '.dtsi': 'devicetree', '.dtso': 'devicetree',
                              '.go': 'go',
                              '.java': 'java',
                              '.js': 'javascript',
                              '.kt': 'kotlin', '.kts': 'kotlin',
                              '.lua': 'lua',
                              '.php': 'php',
                              '.pl': 'perl', 'pm': 'perl',
                              '.py': 'python',
                              '.rs': 'rust',
                              '.scala': 'scala',
                             }

    while True:
        source_file = scan_queue.get()

        parse_result = []

        if verbose:
            scanning_start = datetime.datetime.now(datetime.UTC)
            print(f"{scanning_start} Scanning start {source_file}")
            sys.stdout.flush()

        rel_path = source_file.relative_to(input_directory)
        if cache and str(rel_path) in cached_json:
            file_sha256 = cached_json[str(rel_path)]
        else:
            try:
                # open the file, compute sha256
                with open(source_file, 'rb') as infile:
                    file_hash = hashlib.new('sha256')
                    scanbytes = bytearray(READ_SIZE)
                    bytes_read = infile.readinto(scanbytes)

                    while bytes_read != 0:
                        data = memoryview(scanbytes[:bytes_read])
                        file_hash.update(data)
                        bytes_read = infile.readinto(scanbytes)

                    file_sha256 = file_hash.hexdigest()
            except PermissionError:
                if verbose:
                    scanning_end = datetime.datetime.now(datetime.UTC)
                    print(f"{scanning_end} Scanning end {source_file}")
                    print(f"{scanning_end-scanning_start} Scan duration {source_file}")
                    sys.stdout.flush()
                scan_queue.task_done()
                continue

        out_directory = result_directory / 'sha256' / file_sha256[0] / file_sha256[1] / file_sha256[2] / file_sha256[3]
        report_file = out_directory / f'{file_sha256}.json'

        if rel_path.parent != '':
            (result_directory / 'purls' / purl / rel_path.parent).mkdir(parents=True, exist_ok=True)

        link_name = result_directory / 'purls' / purl / rel_path
        if USE_HARDLINKS:
            # Make sure that the files are kept in sync: report_file is always
            # leading, so if it doesn't exist, then link_name should also not
            # exist. This is only true when using hardlinks.
            if not report_file.exists():
                link_name.unlink(missing_ok=True)
            if not cache:
                link_name.unlink(missing_ok=True)

        if cache and report_file.exists():
            if not link_name.exists(follow_symlinks=False):
                if USE_HARDLINKS:
                    link_name.hardlink_to(report_file)
                else:
                    link_name.symlink_to(report_file.relative_to(link_name.parent, walk_up=True))
            if verbose:
                scanning_end = datetime.datetime.now(datetime.UTC)
                print(f"{scanning_end} Scanning end {source_file}")
                print(f"{scanning_end-scanning_start} Scan duration {source_file}")
                sys.stdout.flush()
            scan_queue.task_done()
            continue

        # run tree-sitter. This probably needs some more work to see if recursion into the
        # nodes is needed (example: comments from ort-application-conventions.gradle.kts )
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

        file_report = {'hashes': {'sha256': file_sha256},
                        'size': source_file.stat().st_size,
                        'tool': {'name': 'hayaku',
                                 'version': HAYAKU_VERSION,
                                 'dependencies': tool_versions,
                                },
                        'scan_date': datetime.datetime.now(datetime.UTC).isoformat(),
                        'parse_result': parse_result,
                      }

        # create the output directory
        out_directory.mkdir(exist_ok=True, parents=True)

        # Write results as JSON.
        with open(report_file, 'w') as outfile:
            # TODO: test lock sanity
            fcntl.flock(outfile, fcntl.LOCK_EX)
            json.dump(file_report, outfile, indent=2)

        if not link_name.exists(follow_symlinks=False):
            if USE_HARDLINKS:
                link_name.hardlink_to(report_file)
            else:
                link_name.symlink_to(report_file.relative_to(link_name.parent, walk_up=True))

        scan_queue.task_done()

@app.command(short_help='Parse files with tree sitter')
@click.option('--input-directory', '-i', required=True, help='Code directory to scan',
              type=click.Path(exists=True, path_type=pathlib.Path, file_okay=False))
@click.option('--out-directory', '-o', required=True, help='Output directory',
              type=click.Path(exists=True, path_type=pathlib.Path, file_okay=False))
@click.option('-j', '--jobs', default=1, type=click.IntRange(min=1),
              help='Number of jobs running simultaneously')
@click.option('--ignore-list', help='file with paths to ignore (one per line)',
              type=click.Path(exists=True, path_type=pathlib.Path, dir_okay=False, readable=True))
@click.option('--purl', required=True, help='PURL identifier for the package')
@click.option('--cache/--no-cache', default=True, show_default=True, help='Cache old results')
@click.option('--json-out', help='Read JSON cache result',
              type=click.Path(exists=True, path_type=pathlib.Path, dir_okay=False, readable=True))
@click.option('--verbose', '-v', is_flag=True)
def parse_files(input_directory, out_directory, jobs, ignore_list, purl, cache, json_out, verbose):
    '''Parse files with tree sitter for a single PURL'''
    # should be a real directory
    if not input_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    if not out_directory.is_dir():
        print(f"{out_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    cached_json = {}
    if json_out and cache:
        try:
            with open(json_out, 'r') as j:
                cached_json = json.load(j)
        except:
            print("Invalid cached JSON results, exiting.", file=sys.stderr)
            sys.exit(1)

    metadata_out_directory = out_directory / 'parse'

    purl = cleanup_purl(purl)

    target_kwargs = {'purl': purl, 'cache': cache, 'verbose': verbose, 'cached_json': cached_json}

    run_processes(input_directory, metadata_out_directory, parse_file,
                  jobs, purl, target_kwargs)

@app.command(short_help='Full scan of a package with every scan available')
@click.option('--input-directory', '-i', required=True, help='Code directory to scan',
              type=click.Path(exists=True, path_type=pathlib.Path, file_okay=False))
@click.option('--out-directory', '-o', required=True, help='Output directory',
              type=click.Path(exists=True, path_type=pathlib.Path, file_okay=False))
@click.option('--rules', '-r', 'rules_file', required=True, help='compiled YARA rules file',
              type=click.Path(exists=True, path_type=pathlib.Path, dir_okay=False, readable=True))
@click.option('--misc-rules', '-m', 'misc_rules_file', required=True,
              help='compiled misc YARA rules file (copyright, etc)',
              type=click.Path(exists=True, path_type=pathlib.Path, dir_okay=False, readable=True))
@click.option('-j', '--jobs', default=1, type=click.IntRange(min=1),
              help='Number of jobs running simultaneously')
@click.option('--ignore-list', help='file with paths to ignore (one per line)',
              type=click.Path(exists=True, path_type=pathlib.Path, dir_okay=False, readable=True))
@click.option('--purl', required=True, help='PURL identifier for the package')
@click.option('--cache/--no-cache', default=True, show_default=True, help='Cache old results')
@click.option('--verbose', '-v', is_flag=True)
@click.pass_context
def scan(ctx, input_directory, out_directory, rules_file, misc_rules_file, jobs,
         ignore_list, purl, cache, verbose):
    '''Scan a single PURL with every scan available'''

    # first compute all metadata
    ctx.invoke(extract_metadata, input_directory=input_directory, out_directory=out_directory,
               jobs=jobs, ignore_list=ignore_list, purl=purl, json_out=True, cache=cache,
               verbose=verbose)

    json_out = out_directory / 'metadata' / 'purls' / f'{purl}.json'

    # then extract licenses, copyrights and other stuff
    ctx.invoke(license_scan, input_directory=input_directory, out_directory=out_directory,
               rules_file=rules_file, misc_rules_file=misc_rules_file, jobs=jobs,
               ignore_list=ignore_list, purl=purl, cache=cache, json_out=json_out,
               verbose=verbose)

    # then extract symbols
    ctx.invoke(extract_symbols, input_directory=input_directory, out_directory=out_directory,
               jobs=jobs, ignore_list=ignore_list, purl=purl, cache=cache,
               json_out=json_out, verbose=verbose)

    # then parse files
    ctx.invoke(parse_files, input_directory=input_directory, out_directory=out_directory,
               jobs=jobs, ignore_list=ignore_list, purl=purl, cache=cache,
               json_out=json_out, verbose=verbose)


def run_processes(input_directory, out_directory, target, jobs, purl, target_kwargs):
    '''Create queues and processes and run them'''
    # create a tree structure for the output results
    (out_directory / 'sha256').mkdir(exist_ok=True, parents=True)

    (out_directory / 'purls' / purl).mkdir(exist_ok=True, parents=True)

    # create a queue, depending on the number of declared processes
    scan_manager = multiprocessing.Manager()
    scan_queue = scan_manager.Queue(maxsize=0)
    process_pool = []

    comments_only = False

    for i in range(0, jobs):
        p = multiprocessing.Process(target=target,
                args=(scan_queue, input_directory, out_directory),
                      kwargs=target_kwargs)
        process_pool.append(p)

    for p in process_pool:
        p.start()

    # now walk the input directory, skip unwanted directories, add files to
    # the queue and wait for the threads to finish processing all files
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

    scan_queue.join()

    # finally terminate all the processes
    for p in process_pool:
        p.terminate()

def cleanup_purl(purl):
    '''Clean up purl components to avoid path traversals'''
    purl = purl.replace('..', '').replace('/./', '/')
    try:
        packageurl.PackageURL.validate_string(purl)
        parsed_purl = packageurl.PackageURL.from_string(purl)
    except ValueError as e:
        print(f"Invalid PURL: {e}", file=sys.stderr)
        sys.exit(1)
    return purl


if __name__ == "__main__":
    app()
