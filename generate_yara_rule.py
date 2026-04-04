#!/usr/bin/env python3

# Copyright 2026 - Armijn Hemel
# Licensed under the terms of the Apache 2.0 license
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
import os
import pathlib
import string
import sys

import click
import frontmatter
import yara

# YARA escape sequences
ESCAPE = str.maketrans({'"': '\\"',
                        '\\': '\\\\',
                        '\t': '\\t',
                        '\n': '\\n'})

# A list of content types, needs to be kept in sync with the code
#CONTENT_TYPES = ['cleaned', 'normal']
CONTENT_TYPES = ['cleaned']

STRIP_CHARS = string.punctuation.replace('+', '')


def write_file(out_name, required_phrases, content, meta,
               rule_name, sequence_length, no_partial_matches,
               tag, file_size, token_overlap, words):
    with open(out_name, 'w') as yara_file:
        # first the rule name, with a tag
        yara_file.write(f'rule {rule_name}: {tag}\n')

        # then create the metadata section
        yara_file.write("{")
        counter = 1

        yara_file.write('\n    meta:\n')
        for (k, v) in meta.items():
            yara_file.write(f'        {k} = "{v}"\n')
        yara_file.write(f'        overlap = {token_overlap}\n')
        yara_file.write(f'        sequence = {sequence_length}\n')
        yara_file.write(f'        size = {file_size}\n')
        yara_file.write(f'        words = {words}\n')

        # then the strings from the content
        yara_file.write('\n    strings:\n\n')

        counter = 1

        for s in sorted(required_phrases):
            try:
                s_translated = s.translate(ESCAPE)
                yara_file.write(f"        $required{counter} = \"{s_translated}\" fullword\n")
                counter += 1
            except Exception as e:
                print(e, file=sys.stderr)

        counter = 1

        for s in content:
            try:
                s_translated = s.translate(ESCAPE)
                yara_file.write(f"        $string{counter} = \"{s_translated}\" fullword\n")
                counter += 1
            except Exception as e:
                print(e, file=sys.stderr)

        # finally the conditions
        yara_file.write('\n    condition:\n')

        if no_partial_matches:
            # Use the length of rule_content to set a minimum file size.
            # This effectively means that there can be no partial matches.
            yara_file.write(f"        filesize >= {file_size} and\n")

        if required_phrases:
            yara_file.write("        all of ($required*) and all of ($string*)\n")
        else:
            yara_file.write("        all of ($string*)\n")
        yara_file.write("}")

@click.command(short_help='process ScanCode license rules and output YARA rules')
@click.option('--input-directory', '-i', required=True,
              help='ScanCode Toolkit license data directory',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--output-directory', '-o', required=True, help='output directory',
              type=click.Path(exists=True, path_type=pathlib.Path))
@click.option('--git-revision', '-g', required=True, help='ScanCode Toolkit Git revision')
@click.option('--sequence-length', '-s', 'sequence_lengths', type=click.IntRange(min=1, max=40),
              multiple=True, help='Token sequence length (default: 1)')
@click.option('--token-overlap', '-t', type=click.IntRange(min=0),
              default=1, help='Token sequence overlap (default: 1)')
def main(input_directory, output_directory, git_revision, sequence_lengths, token_overlap):
    # should be a real directory
    if not input_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    if not output_directory.is_dir():
        print(f"{input_directory} is not a directory, exiting.", file=sys.stderr)
        sys.exit(1)

    # use abbreviated Git hash
    git_revision = git_revision[:10]

    # check if a directory 'rules' exists and is a directory
    rule_directory = input_directory / 'rules'
    if not rule_directory.is_dir():
        print(f"{rule_directory} is not a directory or does not exist, exiting.",
              file=sys.stderr)
        sys.exit(1)

    # check if a directory 'licenses' exists and is a directory
    license_directory = input_directory / 'licenses'
    if not license_directory.is_dir():
        print(f"{license_directory} is not a directory or does not exist, exiting.",
              file=sys.stderr)
        sys.exit(1)

    # check sequence lengths
    if not sequence_lengths:
        sequence_lengths = (1,)

    for s in sequence_lengths:
        if token_overlap >= s:
            print(f"Token overlap {token_overlap} equal to or larger than token sequence length {s}, exiting.",
                  file=sys.stderr)
            sys.exit(1)

    # create output directories
    rules_output_base_directory = output_directory / 'rules'
    rules_output_base_directory.mkdir(exist_ok=True)

    licenses_output_base_directory = output_directory / 'licenses'
    licenses_output_base_directory.mkdir(exist_ok=True)

    # cleanup to avoid possible errors, as later these files are
    # opened as "append", so it is easy to get duplicates when doing
    # multiple runs in sequence.
    for content_type in CONTENT_TYPES:
        for sequence_length in sequence_lengths:
            # remove the top top level file
            top_level_file = output_directory / f'{content_type}_{sequence_length}.yara'
            top_level_file.unlink(missing_ok=True)

            # remove the top level files
            top_level_file = rules_output_base_directory / f'rules_{content_type}_{sequence_length}.yara'
            top_level_file.unlink(missing_ok=True)
            top_level_file = licenses_output_base_directory / f'licenses_{content_type}_{sequence_length}.yara'
            top_level_file.unlink(missing_ok=True)

    # store the metadata of the licenses, dump to JSON later
    licenses_meta = {'git': git_revision, 'licenses': {}}
    rules_meta = {'git': git_revision, 'rules': {}}

    # walk the rules directory to look for RULE files
    for directory, _, files in rule_directory.walk():
        for f in sorted(files):
            if (directory / f).suffix != '.RULE':
                continue

            # parse the YAML frontmatter and extract the content
            with open(directory / f, 'r') as rule_file:
                rule = frontmatter.load(rule_file)

            if 'is_deprecated' in rule:
                if rule['is_deprecated']:
                    continue

            # TODO: skip false positives for now, leave these for ScanCode
            if 'is_false_positive' in rule:
                if rule['is_false_positive']:
                    continue

            rules_meta['rules'][pathlib.Path(f).stem] = rule.metadata

            # first clean up the rule name: no strange characters
            # and don't start the rule name with an integer, so always
            # start it with the word 'rule_' to avoid potential clashes
            # with license texts.
            # Rule names are the same for every token sequence length
            # and normal and cleaned instances.
            rule_name = pathlib.Path(f).stem.replace('-', '__')
            rule_name = rule_name.replace('+', '_plus_')
            rule_name = rule_name.replace('.', '__')
            rule_name = "rule_" + rule_name

            # rule names in YARA cannot be longer than 128 characters.
            # As there currently only seems to be two or three cases where
            # the name exceeds this length and they are significantly different
            # in the first 128 characters, so the name can be truncated without
            # consequences. In case there will be overlaps yara will complain
            # about it. Until then this is good enough.
            if len(rule_name) > 128:
                rule_name = rule_name[:128]

            # store normal content and cleaned up content
            contents = {}

            # check if there are "required phrases" in the content
            required_phrases_not_cleaned = set()
            if '{{' in rule.content and '}}' in rule.content:
                content_split = rule.content.split('{{')
                for c in content_split:
                    if '}}' in c:
                        required_phrases_not_cleaned.add(c.split('}}')[0])

                # remove the "required phrases" indicators from the content
                rule_content = rule.content.replace('{{', '')
                rule_content = rule_content.replace('}}', '')
            else:
                rule_content = rule.content

            contents['normal'] = rule_content

            # ScanCode Toolkit removes punctuation (except + at the end of
            # a token) and superfluous whitespace.
            #
            # This should also be done when scanning files.
            tokens = rule_content.lower().split()
            rule_content = " ".join(filter(lambda x: len(x) >= 1, map(lambda x: x.strip(STRIP_CHARS).lstrip('+'), tokens))).strip()
            contents['cleaned'] = rule_content

            for content_type in CONTENT_TYPES:
                if not rule_content.strip():
                    continue
                rule_content = contents[content_type]
                required_phrases = set()
                if content_type == 'normal':
                    for c in required_phrases_not_cleaned:
                        content_tokens = c.split()
                        required_phrases.add(" ".join(filter(lambda x: len(x) >= 1, content_tokens)))
                elif content_type == 'cleaned':
                    for c in required_phrases_not_cleaned:
                        content_tokens = c.lower().split()
                        required_content = " ".join(filter(lambda x: len(x) >= 1, map(lambda x: x.strip(STRIP_CHARS).lstrip('+'), content_tokens))).strip()
                        required_phrases.add(required_content)
                for sequence_length in sequence_lengths:
                    # store the token sequences
                    content = []

                    rules_output_directory = rules_output_base_directory / content_type / str(sequence_length)
                    rules_output_directory.mkdir(parents=True, exist_ok=True)
                    out_name = rules_output_directory / pathlib.Path(f).with_suffix('.yara')
                    top_level_file = rules_output_base_directory / f'rules_{content_type}_{sequence_length}.yara'

                    if sequence_length == 1:
                        # split the content, add to a set, ignore small (== slow) tokens
                        content_split = list(filter(lambda x: len(x) > 1, rule_content.split()))
                        content = list(set(content_split))
                    else:
                        # split the content and use a sliding window so there is always
                        # some overlap between the strings being added.
                        content_split = list(filter(lambda x: len(x) >= 1, rule_content.split()))
                        window = 0
                        content_tokens_seen = set()
                        while True:
                            content_token = " ".join(content_split[window:window+sequence_length]).strip()
                            if content_token not in content_tokens_seen:
                                if len(content_token) == 1:
                                    # if the last taken happens to be a single character
                                    # then add it to the previous token sequence, if that
                                    # one exists. If it doesn't, then this is a very bad
                                    # rule that should not exist.
                                    if content:
                                        content[len(content) - 1] += f" {content_token}"
                                else:
                                    content.append(content_token)
                                content_tokens_seen.add(content_token)
                            window += sequence_length
                            if window >= len(content_split):
                                break
                            window -= token_overlap

                    if content:
                        # The number of words, which is used to record the
                        # number of words that were matched
                        words = len(content_split)

                        # Placeholder for a possible future feature to do partial matches
                        no_partial_matches = True

                        # write the YARA rule file
                        meta = {
                                'original': pathlib.Path(f).stem,
                                'type': content_type
                               }

                        # write the YARA file. A few values in the "meta" section
                        # need to be written as integers, so they are passed as separate
                        # parameters. This is quite ugly and should be refactored TODO
                        write_file(out_name, required_phrases, content,
                                   meta, rule_name, sequence_length, no_partial_matches,
                                   'from_rule', len(rule_content.encode()), token_overlap,
                                   words)

                        # add an include statement to the top level file
                        with open(top_level_file, 'a') as top_level:
                            top_level.write(f'include "./{content_type}/{sequence_length}/{pathlib.Path(f).with_suffix('.yara')}"\n')

    # walk the licenses directory to look for LICENSE files and do the following:
    #
    # 1. cleanup
    # 2. compute SHA256 of the license texts for both the original (after removing
    #    markup for the "required phrases") and cleaned up versions
    # 3. split the content according to the token sequence(s)
    # 4. generate rules
    for directory, _, files in license_directory.walk():
        for f in sorted(files):
            if (directory / f).suffix != '.LICENSE':
                continue

            # parse the YAML frontmatter and extract the content
            with open(directory / f, 'r') as rule_file:
                rule = frontmatter.load(rule_file)

            if 'is_deprecated' in rule:
                if rule['is_deprecated']:
                    continue

            licenses_meta['licenses'][pathlib.Path(f).stem] = rule.metadata

            # first clean up the rule name: no strange characters
            # and don't start the rule name with an integer, so always
            # start it with the word 'rule_' to avoid potential clashes
            # with license texts.
            # Rule names are the same for every token sequence length
            # and normal and cleaned instances.
            rule_name = pathlib.Path(f).stem.replace('-', '__')
            rule_name = rule_name.replace('+', '_plus_')
            rule_name = rule_name.replace('.', '__')
            rule_name = "license_" + rule_name

            # rule names in YARA cannot be longer than 128 characters.
            # As there currently only seems to be two or three cases where
            # the name exceeds this length and they are significantly different
            # in the first 128 characters, so the name can be truncated without
            # consequences. In case there will be overlaps yara will complain
            # about it. Until then this is good enough.
            if len(rule_name) > 128:
                rule_name = rule_name[:128]

            # store normal content and cleaned up content
            contents = {}

            # also store various hashes for licenses:
            # * regular (after cleanup of just the "required phrases")
            # * after full cleanup
            license_hashes = {}

            # check if there are "required phrases" in the content
            required_phrases_not_cleaned = set()
            if '{{' in rule.content and '}}' in rule.content:
                content_split = rule.content.split('{{')
                for c in content_split:
                    if '}}' in c:
                        required_phrases_not_cleaned.add(c.split('}}')[0])

                # remove the "required phrases" indicators from the content
                rule_content = rule.content.replace('{{', '')
                rule_content = rule_content.replace('}}', '')
            else:
                rule_content = rule.content

            contents['normal'] = rule_content
            license_hashes['sha256'] = hashlib.sha256(rule_content.strip().encode()).hexdigest()

            # ScanCode Toolkit removes punctuation (except + at the end of
            # a token) and superfluous whitespace.
            #
            # This should also be done when scanning files.
            content_tokens = rule_content.lower().split()
            rule_content = " ".join(filter(lambda x: len(x) >= 1, map(lambda x: x.strip(STRIP_CHARS).lstrip('+'), content_tokens))).strip()
            license_hashes['sha256_cleaned'] = hashlib.sha256(rule_content.encode()).hexdigest()
            contents['cleaned'] = rule_content

            for content_type in CONTENT_TYPES:
                if not rule_content.strip():
                    continue
                rule_content = contents[content_type]
                required_phrases = set()
                if content_type == 'normal':
                    for c in required_phrases_not_cleaned:
                        content_tokens = c.split()
                        required_phrases.add(" ".join(content_tokens))
                elif content_type == 'cleaned':
                    for c in required_phrases_not_cleaned:
                        content_tokens = c.lower().split()
                        required_phrases.add(" ".join(map(lambda x: x.strip(STRIP_CHARS).lstrip('+'), content_tokens)))
                for sequence_length in sequence_lengths:
                    # store the token sequences
                    content = []

                    rules_output_directory = licenses_output_base_directory / content_type / str(sequence_length)
                    rules_output_directory.mkdir(parents=True, exist_ok=True)
                    out_name = rules_output_directory / pathlib.Path(f).with_suffix('.yara')
                    top_level_file = licenses_output_base_directory / f'licenses_{content_type}_{sequence_length}.yara'

                    if sequence_length == 1:
                        # split the content, add to a set, ignore small (== slow) tokens
                        content_split = filter(lambda x: len(x) > 1, rule_content.split())
                        content = list(set(content_split))
                    else:
                        # split the content and use a sliding window so there is always
                        # some overlap between the strings being added.
                        content_split = rule_content.split()
                        window = 0
                        content_tokens_seen = set()
                        while True:
                            content_token = " ".join(content_split[window:window+sequence_length])
                            if content_token not in content_tokens_seen:
                                if len(content_token) == 1:
                                    # if the last taken happens to be a single character
                                    # then add it to the previous token sequence, if that
                                    # one exists. If it doesn't, then this is a very bad
                                    # rule that should not exist.
                                    if content:
                                        content[len(content) - 1] += f" {content_token}"
                                else:
                                    content.append(content_token)
                                content_tokens_seen.add(content_token)
                            window += sequence_length
                            if window >= len(content_split):
                                break
                            window -= token_overlap

                    if content:
                        # The number of words, which is used to record the
                        # number of words that were matched
                        words = len(content_split)

                        # Placeholder for a possible future feature to do partial matches
                        no_partial_matches = True

                        # write the YARA rule file
                        meta = {
                                'key': rule.metadata['key'],
                                'original': pathlib.Path(f).stem,
                                'type': content_type,
                               }

                        # write the YARA file. A few values in the "meta" section
                        # need to be written as integers, so they are passed as separate
                        # parameters. This is quite ugly and should be refactored TODO
                        write_file(out_name, required_phrases, content,
                                   meta, rule_name, sequence_length, no_partial_matches,
                                   'from_license', len(rule_content.encode()), token_overlap,
                                   words)

                        # add an include statement to the top level file
                        with open(top_level_file, 'a') as top_level:
                            top_level.write(f'include "./{content_type}/{sequence_length}/{pathlib.Path(f).with_suffix('.yara')}"\n')

    for content_type in CONTENT_TYPES:
        for sequence_length in sequence_lengths:
            top_level_file = (output_directory / f'{content_type}_{sequence_length}.yara').resolve()
            with open(top_level_file, 'w') as top_level:
                if rules_meta['rules']:
                    top_level.write(f'include "./rules/rules_{content_type}_{sequence_length}.yara"\n')
                if licenses_meta['licenses']:
                    top_level.write(f'include "./licenses/licenses_{content_type}_{sequence_length}.yara"')

            # compile each rule set after changing to the rules
            # directory to make sure that the include statements work
            cwd = os.getcwd()
            os.chdir(output_directory)
            with open(top_level_file, 'r') as top_level:
                rules = yara.compile(file=top_level)
            os.chdir(cwd)

            # save the compiled rules
            out_file = output_directory / f'{content_type}_{sequence_length}.yarac'
            rules.save(str(out_file))

    # now write the metadata from the rules and licenses to JSON files
    # so this information can be easily reused by other tools later
    # without needing access to the full ScanCode Toolkit license database
    with open(output_directory / 'rules_meta.json', 'w') as out:
        json.dump(rules_meta, out, indent=4)
    with open(output_directory / 'licenses_meta.json', 'w') as out:
        json.dump(licenses_meta, out, indent=4)

if __name__ == "__main__":
    main()
