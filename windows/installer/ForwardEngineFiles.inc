; Same verified manifest embedded for a read-only native pre-mutation check.
Source: "..\manifest.json"; DestName: "dim-forward-manifest.json"; Flags: dontcopy noencryption
; Runtime is installed under the existing protected product root, not AppData.
Source: "..\engine-runtime\manifest.json"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\engine"; Flags: ignoreversion notimestamp
Source: "..\engine-runtime\payload\*"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\engine\payload"; Flags: ignoreversion recursesubdirs createallsubdirs notimestamp
