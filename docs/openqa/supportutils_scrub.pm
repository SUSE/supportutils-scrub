# SUSE's openQA tests
#
# Copyright 2026 SUSE LLC
# SPDX-License-Identifier: FSFAP

# Package: supportutils-scrub
# Summary: supportutils-scrub obfuscates a supportconfig on the system Python
# - Install supportutils-scrub (and supportutils for the supportconfig steps)
# - Run data/supportutils_scrub/qa-smoke.sh, which:
#   - checks the package (rpm -V, man page, config file)
#   - starts the tool on the system Python (bsc#1269784)
#   - scrubs a made-up supportconfig with --verify and looks for every
#     made-up value in the output
#   - checks that --verify-output flags an unscrubbed tree with exit 3
#   - scrubs a real supportconfig of the SUT and looks for its hostname and MAC
#   - runs supportconfig -j where supportutils has it (3.2.14 and later)
# - Upload the logs
# Maintainer: Ronald Pina <rpina@suse.com>

use Mojo::Base 'consoletest';
use testapi;
use serial_terminal 'select_serial_terminal';
use utils 'zypper_call';

sub run {
    select_serial_terminal;
    zypper_call('in supportutils-scrub supportutils tar xz');
    assert_script_run('cd /tmp && curl -O ' . data_url('supportutils_scrub/qa-smoke.sh'));
    # two supportconfig runs make up most of the time
    assert_script_run('bash /tmp/qa-smoke.sh 2>&1 | tee /tmp/qa-smoke.log; test ${PIPESTATUS[0]} -eq 0', timeout => 2400);
}

sub post_run_hook {
    my ($self) = @_;
    upload_logs('/tmp/qa-smoke.log', failok => 1);
    $self->SUPER::post_run_hook;
}

sub post_fail_hook {
    my ($self) = @_;
    upload_logs('/tmp/qa-smoke.log', failok => 1);
    script_run('tar czf /tmp/scrubqa-logs.tgz /var/tmp/scrubqa.*/*.log');
    upload_logs('/tmp/scrubqa-logs.tgz', failok => 1);
    $self->SUPER::post_fail_hook;
}

1;
