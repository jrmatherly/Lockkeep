# Connect devices to the gateway

You will download a few small files from the console and give them to Intune or another device manager. Claude Code
on those devices then requires the sign-in of your gateway, and Claude Desktop offers it. For one computer,
[connect Claude Code by hand](setup.md#what-to-do-next) instead.

**What was tried:** the Windows scripts, on Windows Server with Windows PowerShell 5.1. Claude Code 2.1.358 with the
file for Linux, in a container.

**Not tried yet:** any device that Intune manages, Claude Code on Windows or a Mac with these settings, and Claude Desktop
with these files. Start with one device of each kind.

## What the files do

On **Site**, select **Download the device files**, and unpack the zip. The files come from the active version, which is
the one that the gateway runs now.

| File | Where it goes | What it sets |
|---|---|---|
| `macos/claude.mobileconfig` | A configuration profile for the Mac | Claude Code: `forceLoginMethod`, `forceLoginGatewayUrl`, `parentSettingsBehavior`. Claude Desktop: `bootstrapUrl` |
| `windows/Set.ps1` | A script that runs as SYSTEM | The same settings in the registry, under `HKLM\SOFTWARE\Policies`. Also `wslInheritsWindowsSettings`, so that Claude Code in WSL gets them too |
| `windows/Detect.ps1` | Beside `Set.ps1`, in a [Remediation](#windows-with-intune) | Nothing. It says whether the settings are there |
| `windows/Remove.ps1` | A script that runs as SYSTEM | Takes away what `Set.ps1` wrote |
| `linux/managed-settings.json` | `/etc/claude-code/` | The three settings for Claude Code |

`forceLoginMethod` and `forceLoginGatewayUrl` make Claude Code ask for the sign-in of your gateway. `bootstrapUrl` tells
Claude Desktop where to get its settings. `parentSettingsBehavior` lets Claude Desktop pass the gateway's network rules
on to the Claude Code sessions that it starts.

The files hold no secret. Your rules for Claude Code, the models and the MCP servers aren't in them: people get those from
the gateway after they sign in, so a change in the console needs no new files. Most permission rules
[don't reach Claude Desktop](configuration-pages.md#managed-policy).

**The files don't stop other ways to use Claude.** A person can still choose claude.ai in Claude Desktop. In Claude Code,
a person can still use their own account at a cloud provider, such as Amazon Bedrock.

## Before you start

**Know what changes for people:**

- They sign in twice, once in Claude Code and once in Claude Desktop. In Claude Code, they also have to accept the
  gateway's certificate. [Send them its fingerprint first](https://code.claude.com/docs/en/claude-apps-gateway#connect-developers).
- Claude Code needs the gateway from then on. Outside your network or VPN, it exits at its start.
- Claude Code no longer starts for anybody who uses an API key of their own, until they remove it. A key that an earlier
  Claude Console sign-in saved counts too. A claude.ai sign-in no longer works in Claude Code either. Leave out computers
  that run Claude Code without a person, such as CI runners.

**Check the gateway:**

- It needs an `https://` address on your private network, because Claude Code refuses a gateway with a public one.
  [Use an https address](setup.md#use-an-https-address) says more. If your internal network uses public addresses that you
  own, Claude Code also needs
  [`gatewayInternalNetworks`](https://code.claude.com/docs/en/claude-apps-gateway#allow-a-gateway-on-public-address-space-you-own)
  on each device. These files don't have it, so such a device needs
  [its own policy](#a-device-with-its-own-policy) with this key.
- It has to let people use Claude Desktop. If you left that choice on in the setup, it does. Otherwise, add a section on
  [Fleet lane](configuration-pages.md#fleet-lane). In a config of your own, the policy with `match: {}` needs at least
  [`desktop: {}`](https://code.claude.com/docs/en/claude-apps-gateway-config#claude-desktop-overlay).
- It allows 30 sign-in starts and 10 codes in 10 minutes for each network address. Behind a load balancer that isn't in
  `listen.trusted_proxies`, everybody shares one address, so
  [set that first](setup.md#after-the-setup). If many people still share an address, raise `rate_limits`, as Anthropic
  describes under [Large rollouts](https://code.claude.com/docs/en/claude-apps-gateway-deploy#large-rollouts).

**Check the versions.** Use Claude Code 2.1.282 or later and Claude Desktop 1.10628.0 or later. An older Claude Code can go
on with a sign-in that it saved before.

**Look for a policy that is there already:**

- On Windows, `Set.ps1` stops without a change when the computer has another policy for Claude Code, or a setting for
  Claude Desktop that isn't about updates, the network proxy and a few others. The error names it. Go on with
  [A device with its own policy](#a-device-with-its-own-policy).
- **Settings for updates stay, but stop working.** Once Claude Desktop uses the gateway, it ignores the device's value of
  [every setting that the gateway can send](https://claude.com/docs/third-party/claude-desktop/configuration-format#which-configuration-source-applies-on-a-device),
  also when the gateway doesn't send it. Examples are `disableAutoUpdates` and `disableDeploymentModeChooser`. Set what
  you need on [Fleet lane](configuration-pages.md#fleet-lane), and publish, before you run the script.
- `Set.ps1` can't see a policy that is set for each user (`HKCU`). Such a policy stops applying as soon as the script
  has run.
- A value that is already the same as ours counts as ours, so `Remove.ps1` deletes it too. A blank `Settings` or
  `bootstrapUrl` counts as none.
- On a Mac, nothing checks for you. Look in your device manager for a profile with `com.anthropic.claudecode` or
  `com.anthropic.claudefordesktop`, and don't assign a second one. With our profile, Claude Code also ignores most of a
  `managed-settings.json` file on the Mac.

### A device with its own policy

In a terminal, after the sign-in, the gateway's settings replace most of a policy for Claude Code on the device. Its
rules, such as `deny`, then stop, and [no warning appears](https://code.claude.com/docs/en/managed-settings#how-claude-code-combines-managed-sources).

Claude Desktop does the same with every setting that the gateway can send.

1. Put the rules for Claude Code on **Managed policy** and the settings for Claude Desktop on **Fleet lane**, and publish.
   Keep the rules in the device's policy too, because the sessions inside Claude Desktop still read them there.
2. Add the three settings from `linux/managed-settings.json` to the policy on the device. For WSL, also add
   `"wslInheritsWindowsSettings": true`.
3. For Claude Desktop on Windows, set the text value (`REG_SZ`) `bootstrapUrl` under `HKLM\SOFTWARE\Policies\Claude` to the
   gateway's address with `/user/bootstrap` at the end. On a Mac, add `bootstrapUrl` to the profile for
   `com.anthropic.claudefordesktop`. Remove `bootstrapOidc`, `bootstrapHeaders`, `bootstrapHeadersHelper` and
   `bootstrapEnabled`, because they change the sign-in or turn it off.
4. Don't assign our files to this device.

## Windows with Intune

Choose one of two ways:

| | Platform script | Remediation |
|---|---|---|
| Runs | Once, again for each new user of the computer, and after you change it. After a failure, up to three more times | On a schedule |
| Repairs a value that somebody deleted | No | Yes |
| When somebody changed a value | Nothing happens | It fails, and changes nothing |
| Licence | Any with Intune | Windows Enterprise E3 or E5, Education A3 or A5, or VDA. [Details](https://learn.microsoft.com/intune/device-management/tools/deploy-remediations#licensing) |

For a **platform script**, in the Microsoft Intune admin center:

1. Select **Devices** > **Scripts and remediations** > **Platform scripts** > **Add** > **Windows 10 and later**.
2. Enter a name. In **Script settings**, choose `Set.ps1`.
3. Set **Run this script using the logged on credentials** to **No**.
4. Set **Enforce script signature check** to **No**, because the script isn't signed.
5. Set **Run script in 64-bit PowerShell host** to **Yes**. The script refuses to run in the 32-bit one.
6. Assign it to a group with one test device, and select **Add**. The device must be joined to Microsoft Entra ID, not only
   registered.
7. Restart the device. The result is under the script's **Monitor** > **Device status**.

For a **Remediation**:

1. Select **Devices** > **Manage devices** > **Scripts and remediations** > **Create script package**.
2. In **Settings**, choose `Detect.ps1` as the detection script and `Set.ps1` as the remediation script.
3. Set the same three options as above.
4. Assign it, and choose how often it runs.

Microsoft's pages have the details: [platform scripts](https://learn.microsoft.com/intune/device-management/tools/run-powershell-scripts-windows)
and [Remediations](https://learn.microsoft.com/intune/device-management/tools/deploy-remediations).

## Mac with Intune

1. Select **Devices** > **Manage devices** > **Configuration** > **Create** > **New policy**.
2. Choose the platform **macOS**, the profile type **Templates** and the template **Custom**.
3. Enter a name. As the **Deployment channel**, choose **Device channel**. You can't change it later.
4. As the **Configuration profile file**, choose `claude.mobileconfig`.
5. Assign it to a group with one test device, and create it.

Microsoft's pages have the details:
[custom profiles](https://learn.microsoft.com/intune/device-configuration/templates/configure-custom-settings) and
[custom settings for Apple devices](https://learn.microsoft.com/intune/device-configuration/templates/configure-custom-settings-apple).

## Linux

Copy `managed-settings.json` to `/etc/claude-code/managed-settings.json`. The owner is root and the mode is `644`. If a
file is there already, add the three settings to it instead.

Claude Desktop on Linux reads another file, `/etc/claude-desktop/managed-settings.json`. There, `bootstrapUrl` is the
gateway's address with `/user/bootstrap` at the end. We didn't try it, and the download has no file for it. Anthropic
describes
[the file](https://claude.com/docs/third-party/claude-desktop/configuration-format#the-linux-configuration-file).

## Install the apps

The files don't install anything. Install the apps after the settings have arrived, and restart an app that was running.
Use Anthropic's own installers:

- **Claude Desktop on Windows:** Anthropic's
  [scripts and steps for Intune](https://downloads.claude.ai/releases/enterprise/intune/Claude-Intune-README.md).
- **Claude Desktop on a Mac:** the `.pkg` file from
  [Anthropic's list](https://claude.com/docs/third-party/claude-desktop/installation#install-the-app).
- **Claude Code:** [every way to install it](https://code.claude.com/docs/en/setup).

## Check a device

1. Start `claude` in a terminal. It leads to the sign-in of your gateway. If you see the usual prompt instead, enter `/login`.
   Sign in, and ask Claude something.
2. Enter `/status`. The line **Setting sources** shows `(remote)`: these settings come from the gateway. The line
   **Skipped sources** shows the device's own source: `HKLM` on Windows, `plist` on a Mac or `file` on Linux. If the
   gateway sends no settings for Claude Code, **Setting sources** shows the device's source instead. If neither line
   shows it, the files didn't arrive.
3. Open Claude Desktop. Its first page offers the sign-in of your gateway.

## When it doesn't work

| What you see | What to do |
|---|---|
| Claude Code: `Administrator policy requires a Cloud gateway sign-in on this machine` | The person has an API key of their own. Remove the variable `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`, remove `apiKeyHelper` from their settings, or run `claude auth logout` |
| Claude Code: `Not signed in to the Cloud gateway — run /login` | Enter `/login` |
| Claude Code: `Gateway hosts must be on your organization's private network` | The gateway's name leads to a public address on this device. Connect to your VPN, or correct the name in your internal DNS |
| Claude Code: `The gateway is limiting sign-in attempts right now` | See "Check the gateway" [above](#before-you-start) |
| `Set.ps1`: `Run this in 64-bit PowerShell` | Delete the script in Intune, and add it again with the 64-bit option on **Yes**. Changing the option of an existing script may not run it |
| `Set.ps1`: `already has a value … that these files did not write` | Another policy owns that value. See [A device with its own policy](#a-device-with-its-own-policy) |
| `Set.ps1`: `Claude Desktop already has a policy` | The text names the settings that are there. Remove them at their source, or see [A device with its own policy](#a-device-with-its-own-policy) |
| `Set.ps1`: `Claude Code already has a policy in …` | A file has the rules for Claude Code. See [A device with its own policy](#a-device-with-its-own-policy) |
| `Set.ps1` passes, but Claude Desktop doesn't offer the gateway | Look for `deploymentMode` under `HKLM\SOFTWARE\Policies\Claude`. With `1p`, Claude Desktop ignores the gateway. `Set.ps1` says so and leaves the value alone |
| Claude Desktop refuses sessions in WSL | On a managed device it does, until `disableWslSessions` is `false` in the [registry](https://claude.com/docs/third-party/claude-desktop/configuration#disablewslsessions). `Set.ps1` leaves this value alone |

Intune shows a script that stopped as failed. To read the reason, open PowerShell (64-bit) on the device as an administrator,
and run the script. If nothing stops it now, it writes the settings:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\Set.ps1
```

## Change the address

Download the files again after you publish a change of the gateway's address, or of the display name or the DNS prefix on
**Site**. Nothing else in the console changes them.

Devices use the old address until they have the new files, so keep it working until then. Afterwards, everybody signs in
again.

- **Windows:** replace the script in Intune. In a Remediation, replace both `Detect.ps1` and `Set.ps1`. The new `Set.ps1`
  replaces its own earlier values.
- **Mac:** put the new file into the same Intune policy. The Mac replaces the profile, because its identifier stays the
  same. After a change of the DNS prefix, the identifier is another one. Then unassign the old policy, wait until the
  profile is gone, and create a new policy.
- **Linux:** replace the file.

## Take the settings away

First ask people to sign out: `/logout` in Claude Code, and **Log out** in the account menu of Claude Desktop. A saved sign-in can outlive the
files.

**Windows:**

1. Unassign `Set.ps1` or the Remediation. This alone changes nothing on the device, but a script that stays
   assigned can write the settings again.
2. Wait until the devices have checked in with Intune.
3. Assign `Remove.ps1` as a platform script, with the same three options as `Set.ps1`.

`Remove.ps1` keeps a value that somebody changed after us, and its output names it. You can also look at `Settings` under
`HKLM\SOFTWARE\Policies\ClaudeCode` and at `bootstrapUrl` under `HKLM\SOFTWARE\Policies\Claude`. To connect the devices again
later, unassign `Remove.ps1` and add `Set.ps1` as a new script.

**Mac:** unassign the profile. The Mac then loses it.

**Linux:** delete the file, or the three settings in it.
