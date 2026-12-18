# Record: DEMO_BIN=<dir with mcp-safeguard + python on it> DEMO_DIR=<copy of labs/> vhs docs/launch/demo.tape
Output docs/launch/demo.gif
Output docs/launch/demo.mp4

Set Shell "bash"
Set FontSize 19
Set Width 1200
Set Height 700
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 40ms
Set Framerate 20

Hide
Type "export PS1='$ ' PATH=$DEMO_BIN:$PATH PYTHONDONTWRITEBYTECODE=1" Enter
Type "cd $DEMO_DIR/01-toolbox-redirect-ssrf && clear" Enter
Sleep 1s
Show

Type "sed -n 44,58p server.py" Enter
Sleep 6s
Hide
Type "clear" Enter
Show
Sleep 300ms

Type "mcp-safeguard live -- python server.py" Enter
Sleep 13s
Type "python solution/exploit.py 2>/dev/null" Enter
Sleep 8s
