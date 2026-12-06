; Same verified manifest embedded for a read-only native pre-mutation check.
Source: "..\manifest.json"; DestName: "dim-forward-manifest.json"; Flags: dontcopy noencryption
Source: "..\engine-plan.sha256"; DestName: "dim-forward-plan.sha256"; Flags: dontcopy noencryption
; Native plan identity is installation metadata, not a self-referential payload row.
Source: "..\manifest.json"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\engine-plan"; Flags: ignoreversion notimestamp
Source: "..\engine-plan.sha256"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\engine-plan"; DestName: "manifest.sha256"; Flags: ignoreversion notimestamp
; Runtime is installed under the existing protected product root, not AppData.
Source: "..\engine-runtime\manifest.json"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\engine"; Flags: ignoreversion notimestamp
Source: "..\engine-runtime\payload\*"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\engine\payload"; Flags: ignoreversion recursesubdirs createallsubdirs notimestamp
