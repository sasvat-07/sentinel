# bash completion for sentinel
_sentinel() {
    local cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD - 1]} words=""
    COMPREPLY=()
    # Bash splits "--format=json" at the "="; treat it like "--format json".
    if [[ $cur == "=" ]]; then
        cur=""
    elif [[ $prev == "=" ]]; then
        prev=${COMP_WORDS[COMP_CWORD - 2]}
    fi
    case $prev in
    --format) words="text json sarif" ;;
    --fail-on) words="low medium high critical" ;;
    --config | --baseline | --baseline-write | --output)
        mapfile -t COMPREPLY < <(compgen -f -- "$cur")
        return
        ;;
    --exclude | --max-size | --min-confidence | -j | --workers | --jobs) return ;;
    *)
        case ${COMP_WORDS[1]} in
        "$cur") words="scan hook config rules --help --version" ;;
        scan)
            words="--format --output --staged --hook --fail-on --min-confidence --baseline
                --baseline-write --config --exclude --max-size -j --workers --jobs --no-entropy
                --no-redact --strict --timing --verbose --help"
            ;;
        config) words="--config --help" ;;
        hook) [[ $COMP_CWORD -eq 2 ]] && words="install remove --help" ;;
        rules) [[ $COMP_CWORD -eq 2 ]] && words="lint --help" ;;
        esac
        if [[ $cur != -* && ${COMP_WORDS[1]} != "$cur" && ${COMP_WORDS[1]} != hook &&
            $COMP_CWORD -ge 2 && $words != lint* ]]; then
            mapfile -t COMPREPLY < <(compgen -f -- "$cur")
            return
        fi
        ;;
    esac
    mapfile -t COMPREPLY < <(compgen -W "$words" -- "$cur")
}
complete -o filenames -F _sentinel sentinel
