# Terminal demo shown at the top of README.md (docs/demo.gif).
#
# Regenerate from the repository root with VHS (https://github.com/charmbracelet/vhs),
# which needs ttyd and ffmpeg on PATH, plus jq and column for the table step:
#
#   go install github.com/charmbracelet/vhs@latest
#   vhs docs/demo.tape
#
# Everything shown comes from the synthetic records in fixtures/cloudtrail
# (account 111111111111, @example.com people). The hidden setup builds the
# binary and runs the demo in a fresh temporary folder, so no local path,
# user name or host name appears in the recording.

Output docs/demo.gif

Set Shell "bash"
Set FontSize 12
Set Width 840
Set Height 520
Set Padding 16
Set Framerate 10
Set TypingSpeed 25ms
Set Theme "Dracula"
Set CursorBlink false

Hide
Type "D=$(mktemp -d) && go build -o $D/simple-change ./cmd/simple-change && for f in fixtures/cloudtrail/*.json; do case $f in *.expected.json) ;; *) jq -c . $f ;; esac; done > $D/cloudtrail.jsonl && cd $D && export PATH=$D:$PATH PS1='$ ' && clear"
Enter
Sleep 20s
Show

# 1. Read CloudTrail records into the local timeline.
Type "simple-change timeline ingest --in cloudtrail.jsonl"
Enter
Sleep 2s

# 2. Who made each change, how sure, and was it a console click?
Type `simple-change timeline attribute | jq -r '[.attribution.confidence, (if .attribution.clickops then "ClickOps" else "-" end), .source_action, .attribution.actor_id // "unattributed"] | @tsv' | column -t`
Enter
Sleep 7s

Type "clear"
Enter

# 3. One resource's history: someone opened SSH to the world from the console.
Type "simple-change timeline show --entity arn:aws:ec2:us-east-1:111111111111:security-group/sg-011a1b2c3d4e5f6a7"
Enter
Sleep 7s

Hide
Type "cd / && rm -rf $D"
Enter
Sleep 500ms
