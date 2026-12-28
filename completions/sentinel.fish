# fish completion for sentinel
set -l commands scan hook config rules
complete -c sentinel -f
complete -c sentinel -s h -l help -d 'Show help'
complete -c sentinel -n "not __fish_seen_subcommand_from $commands" -l version -d 'Show the version'
complete -c sentinel -n "not __fish_seen_subcommand_from $commands" -a scan -d 'Scan files or directories'
complete -c sentinel -n "not __fish_seen_subcommand_from $commands" -a hook -d 'Manage the pre-commit hook'
complete -c sentinel -n "not __fish_seen_subcommand_from $commands" -a config -d 'Show the settings that apply'
complete -c sentinel -n "not __fish_seen_subcommand_from $commands" -a rules -d 'Work with detection rules'

complete -c sentinel -n '__fish_seen_subcommand_from hook; and not __fish_seen_subcommand_from install remove' -a install -d 'Block commits that add secrets'
complete -c sentinel -n '__fish_seen_subcommand_from hook; and not __fish_seen_subcommand_from install remove' -a remove -d 'Remove Sentinel from the hook'
complete -c sentinel -n '__fish_seen_subcommand_from rules; and not __fish_seen_subcommand_from lint' -a lint -d 'Check rules for mistakes'
complete -c sentinel -n '__fish_seen_subcommand_from lint' -F

complete -c sentinel -n '__fish_seen_subcommand_from scan config' -F
complete -c sentinel -n '__fish_seen_subcommand_from scan config' -l config -r -F -d 'Use this config file'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l format -x -a 'text json sarif' -d 'Report format'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l output -r -F -d 'Write the report to a file'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l staged -d 'Scan only lines added in the Git index'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l hook -d 'Pre-commit mode'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l fail-on -x -a 'low medium high critical' -d 'Lowest severity that fails the scan'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l min-confidence -x -d 'Lowest confidence that fails the scan'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l baseline -r -F -d 'Hide findings listed in a baseline'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l baseline-write -r -F -d 'Write findings to a baseline'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l exclude -x -d 'Skip matching paths'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l max-size -x -d 'Skip larger files (MiB)'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -s j -l workers -l jobs -x -d 'Number of threads'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l no-entropy -d 'Turn off the check for random-looking strings'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l no-redact -d 'Show whole secrets'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l strict -d 'Exit with 2 if a file could not be fully scanned'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l timing -d 'Print stage timings'
complete -c sentinel -n '__fish_seen_subcommand_from scan' -l verbose -d 'Print the version and thread count'
