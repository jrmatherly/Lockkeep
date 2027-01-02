# Connect devices to the gateway

**You need Lockkeep 0.2 or later.** Earlier versions don't have the download.

You will download a few small files from the console and give them to Intune or another device manager. Claude Code
on those devices then requires the sign-in of your gateway, and Claude Desktop offers it. For one computer,
[connect Claude Code by hand](setup.md#what-to-do-next) instead.

**What was tried:**

- The Windows scripts, on Windows Server with Windows PowerShell 5.1.
- Intune with one computer with Windows 11 Pro: `Set.ps1` as a platform script, a Remediation that puts a deleted value
  back and refuses a changed one, `Remove.ps1`, and the [requirement rule](#on-windows-with-intune) that keeps an app
  back until the settings are there.
- Intune with one Mac, a virtual machine with macOS 27.2.1: the profile, a changed profile that replaces it without a
  new sign-in, and taking the profile away.
- Claude Code 2.1.358 and Claude Desktop on both, with the sign-in of the gateway and answers in the terminal, the chat
  and the Code tab. On Windows, also a task that runs a command (Cowork).
- [Your rules in the Code tab](#let-your-rules-reach-the-code-tab) and the files for
  [only this gateway](#allow-only-this-gateway), on both.
- Claude Code 2.1.358 with the file for Linux, in a container.

**Not tried yet:** apps that Intune installs as **Required** (on Windows, ours were **Available** in Company Portal), apps
that Intune installs on a Mac (we installed them by hand), App Control, a Mac that isn't a virtual machine, tasks
(Cowork) in Claude Desktop on a Mac, and Claude Code in WSL. With the files for only this gateway, we haven't tried a
person who is signed in to claude.ai in Claude Desktop when the files arrive, or the way back to the first files with
Intune. Start with one device of each kind.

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
the gateway after they sign in, so a change in the console needs no new files. Most permission rules don't reach Claude
Desktop, until you [let them reach its Code tab](#let-your-rules-reach-the-code-tab). The setup does that for the tiers
Company and Regulated.

**The files don't stop other ways to use Claude.** A person can still choose claude.ai in Claude Desktop. In Claude Code,
a person can still use their own account at a cloud provider, such as Amazon Bedrock. Another download
[stops both](#allow-only-this-gateway).

## Before you start

**Know what changes for people:**

- They sign in twice, once in Claude Code and once in Claude Desktop. In Claude Code, they also have to accept the
  gateway's certificate. [Send them its fingerprint first](https://code.claude.com/docs/en/claude-apps-gateway#connect-developers).
- Claude Code needs the gateway from then on. Outside your network or VPN, it exits at its start.
- Claude Code no longer starts for anybody who uses an API key of their own and isn't signed in to the gateway yet, until
  they remove the key. A key that an earlier
  Claude Console sign-in saved counts too. A claude.ai sign-in no longer works in Claude Code either. Leave out computers
  that run Claude Code without a person, such as CI runners.

**Check the gateway:**

- It needs an `https://` address on your private network, because Claude Code refuses a gateway with a public one.
  [Use an https address](setup.md#use-an-https-address) says more. If your internal network uses public addresses that you
  own, Claude Code also needs
  [`gatewayInternalNetworks`](https://code.claude.com/docs/en/claude-apps-gateway#allow-a-gateway-on-public-address-space-you-own)
  on each device. These files don't have it, so such a device needs
  [its own policy](#a-device-with-its-own-policy) with this key.
- It has to let people use Claude Desktop. If you left that choice on in the setup, it does. Otherwise, **Site** shows a
  warning beside the download. Follow it to [Fleet lane](configuration-pages.md#fleet-lane), which has a button for the
  recommended settings or leads to the page that adds them. If you use a [tier](configuration-pages.md#tiers), choose it
  again on that draft. Then publish the draft. In a config of your own, the policy
  with `match: {}` needs at least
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
   Keep the rules in the device's policy too, because the sessions inside Claude Desktop still read them there. Only the
   Code tab stops doing so, once you [let your rules reach it](#let-your-rules-reach-the-code-tab).
2. Add the three settings from `linux/managed-settings.json` to the policy on the device. For WSL, also add
   `"wslInheritsWindowsSettings": true`.
3. For Claude Desktop on Windows, set the text value (`REG_SZ`) `bootstrapUrl` under `HKLM\SOFTWARE\Policies\Claude` to the
   gateway's address with `/user/bootstrap` at the end. On a Mac, add `bootstrapUrl` to the profile for
   `com.anthropic.claudefordesktop`. Remove `bootstrapOidc`, `bootstrapHeaders`, `bootstrapHeadersHelper` and
   `bootstrapEnabled`, because they change the sign-in or turn it off.
4. To [allow only this gateway](#allow-only-this-gateway), first
   [let your rules reach the Code tab](#let-your-rules-reach-the-code-tab), or the sessions inside Claude Desktop stop.
   Then also add `"allowedProviders": ["gateway"]` for Claude Code, and
   `deploymentMode` with the text value `3p` beside `bootstrapUrl`.
5. Don't assign our files to this device.

## Windows with Intune

Choose one of two ways. **Use the Remediation if you have the licence.** A platform script has no
schedule, so nothing repairs a value that somebody deletes later.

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

For a **Remediation**, an Intune administrator first confirms the licence, once: under **Tenant administration** >
**Connectors and tokens** > **Windows data**, turn on
[**I confirm that my tenant owns one of these licenses**](https://learn.microsoft.com/intune/privacy/enable-windows-diagnostic-data#enable-windows-license-verification).
Until then, you can't create a script package. Then:

1. Select **Devices** > **Manage devices** > **Scripts and remediations** > **Create script package**.
2. In **Settings**, choose `Detect.ps1` as the detection script and `Set.ps1` as the remediation script.
3. Set the same three options as above. The 64-bit option is **No** at first, so change it.
4. Assign it to a group with one test device. As the schedule, choose **Hourly** or **Daily**. With **Once**, it repairs
   nothing later. A device gets a new Remediation after a restart, after a sign-in or within 8 hours.
5. To run it at once, open the device under **Devices** > **All devices**, and select **Run remediation**.
6. The result is under the Remediation's **Device status**, some minutes after the run.

Microsoft's pages have the details: [platform scripts](https://learn.microsoft.com/intune/device-management/tools/run-powershell-scripts-windows)
and [Remediations](https://learn.microsoft.com/intune/device-management/tools/deploy-remediations).

### After you change a Remediation

For new files, replace both `Detect.ps1` and `Set.ps1`.

**Restart the device after you change or unassign a Remediation.** Until a restart, a sign-in to Windows or the next
fetch within 8 hours, the schedule can still run the copy that the device already has. **Run remediation** uses the new
scripts at once, but the next scheduled run of the old copy puts the old settings back.

## Mac with Intune

1. Select **Devices** > **Manage devices** > **Configuration** > **Create** > **New policy**.
2. Choose the platform **macOS**, the profile type **Templates** and the template **Custom**.
3. Enter a name for the policy.
4. On **Configuration settings**, enter a **Custom configuration profile name**, which
   [people see on the Mac](https://learn.microsoft.com/intune/device-configuration/templates/configure-custom-settings-apple#custom-configuration-profile-settings).
   As the **Deployment channel**, choose **Device channel**. You can't change it later. As the **Configuration profile
   file**, choose `claude.mobileconfig`.
5. Assign it to a group with one test device, and create it.

Microsoft's pages have the details:
[custom profiles](https://learn.microsoft.com/intune/device-configuration/templates/configure-custom-settings) and
[custom settings for Apple devices](https://learn.microsoft.com/intune/device-configuration/templates/configure-custom-settings-apple).

## Linux

Copy `managed-settings.json` to `/etc/claude-code/managed-settings.json`. The owner is root and the mode is `644`. If a
file is there already, add the settings from ours to it instead.

Claude Desktop on Linux reads another file, `/etc/claude-desktop/managed-settings.json`. There, `bootstrapUrl` is the
gateway's address with `/user/bootstrap` at the end. We didn't try it, and the download has no file for it. Anthropic
describes
[the file](https://claude.com/docs/third-party/claude-desktop/configuration-format#the-linux-configuration-file).

## Install the apps

The files don't install anything. **Install the apps after the settings have arrived.** An app that comes first doesn't
offer the sign-in of your gateway. Restart an app that was running. Use Anthropic's own installers:

- **Claude Desktop on Windows:** Anthropic's
  [scripts and steps for Intune](https://downloads.claude.ai/releases/enterprise/intune/Claude-Intune-README.md).
- **Claude Desktop on a Mac:** the `.pkg` file from
  [Anthropic's list](https://claude.com/docs/third-party/claude-desktop/installation#install-the-app).
- **Claude Code:** [every way to install it](https://code.claude.com/docs/en/setup).

### On Windows with Intune

**Let each app wait for the settings.** If you add an app as a **Windows app (Win32)**, give it a
[requirement rule](https://learn.microsoft.com/intune/app-management/deployment/add-win32#step-3-requirements). Under
**Requirements** > **Configure additional requirement rules**, select **Add**:

| Field | Value |
|---|---|
| **Requirement type** | **Registry** |
| **Key path** | `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Claude` |
| **Value name** | `bootstrapUrl` |
| **Registry key requirement** | **Value exists** |
| **Associated with a 32-bit app on 64-bit clients** | **No** |

The rule suits both apps, because `Set.ps1` writes the settings for Claude Code before this value. Until the value is
there, Intune doesn't install the app. Company Portal then shows **Requirements not met** and a **Retry** button. After the
settings arrive, an app that somebody had asked for may install by itself, so wait some minutes before a retry. Without the
rule, the order is left to chance: Microsoft says
[not to rely on a script running first](https://learn.microsoft.com/intune/device-management/tools/run-powershell-scripts-windows#before-you-begin).

On a [device with its own policy](#a-device-with-its-own-policy), `Set.ps1` doesn't write this value, so the app waits until
you do step 3 there. Do that step also when the device gets only Claude Code, or leave the rule out for it. If that policy
already has a `bootstrapUrl` of its own, the app doesn't wait: the rule checks only that a value exists, not that it is the
address of your gateway.

**Tell people what to expect.** If Intune installs Claude Desktop for the whole computer, somebody who is signed in to
Windows may see it only after the next sign-in. Say so in the app's description. Upload a logo for each app too, because
Company Portal shows a grey placeholder without one.

**Prepare Windows:**

- **Claude Desktop** comes as an app package from outside the Microsoft Store. If your security baseline sets **Allow all
  trusted apps to install**, [set it to enabled](https://claude.com/docs/third-party/claude-desktop/installation#prepare-windows-devices).
  Otherwise the installation can fail with `0x80073CFF`.
- **Tasks (Cowork) in Claude Desktop** need the Windows feature **Virtual Machine Platform** to run commands and to create
  Word, Excel, PowerPoint or PDF files. Before version 20.3155.0, most devices without it
  [run no tasks at all](https://claude.com/docs/third-party/claude-desktop/installation#tasks-without-the-virtual-machine).
  Turning it on takes an administrator and a restart.
- **Git for Windows** is [optional](https://code.claude.com/docs/en/setup#install-on-native-windows). Without it, Claude
  Code runs its commands in PowerShell. With it, Claude Code can have both tools. A rule for `Bash` doesn't limit
  PowerShell, so write a rule for `PowerShell` in both cases. Deny there everything that you deny for `Bash`: with Git for
  Windows, a deny rule for `Bash` alone
  [turns the PowerShell tool off](https://code.claude.com/docs/en/tools-reference#bash-deny-rules-also-turn-off-the-powershell-tool),
  and a narrow rule for `PowerShell` keeps it on.
- **App Control for Business:** if you enforce it, allow both apps by their publisher, `Anthropic, PBC`. If your policy has
  any rule by package family name, Claude Desktop needs one too, for `Claude_pzs8sxrjxfjjc`, because
  [the two kinds can't be mixed](https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/design/manage-packaged-apps-with-appcontrol#using-app-control-to-manage-packaged-apps)
  for app packages. Trust in Intune as a managed installer isn't enough, because it
  [doesn't cover apps that update themselves](https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/design/configure-authorized-apps-deployed-with-a-managed-installer#known-limitations-with-managed-installer).

## Check a device

1. Start `claude` in a terminal. It leads to the sign-in of your gateway. If you see the usual prompt instead, enter `/login`.
   Sign in, and ask Claude something.
2. Enter `/status`. The line **Setting sources** shows `(remote)`: these settings come from the gateway. The line
   **Skipped sources** shows the device's own source: `HKLM` on Windows, `plist` on a Mac or `file` on Linux. If the
   gateway sends no settings for Claude Code, **Setting sources** shows the device's source instead. If neither line
   shows it, the files didn't arrive.
3. Open Claude Desktop. Its first page offers the sign-in of your gateway.
4. When the test device works, assign the same script, Remediation or profile, and the apps, to the groups with your other
   devices.

## When it doesn't work

| What you see | What to do |
|---|---|
| Claude Code: `Administrator policy requires a Cloud gateway sign-in on this machine` | The person has an API key of their own. Remove the variable `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`, remove `apiKeyHelper` from their settings, or run `claude auth logout` |
| Claude Code: `Your organization's managed settings allow Claude Code to use:` | The device allows [only this gateway](#allow-only-this-gateway), and the person uses another provider. Remove its settings, such as `CLAUDE_CODE_USE_BEDROCK`, and enter `/login` |
| Claude Code: `Not signed in to the Cloud gateway — run /login` | Enter `/login` |
| Claude Code: `Gateway hosts must be on your organization's private network` | The gateway's name leads to a public address on this device. Connect to your VPN, or correct the name in your internal DNS |
| Claude Code: `The gateway is limiting sign-in attempts right now` | See "Check the gateway" [above](#before-you-start) |
| `Set.ps1`: `Run this in 64-bit PowerShell` | Delete the script in Intune, and add it again with the 64-bit option on **Yes**. Changing the option of an existing script may not run it |
| `Set.ps1`: `already has a value … that these files did not write` | Another policy owns that value. See [A device with its own policy](#a-device-with-its-own-policy) |
| `Set.ps1`: `Claude Desktop already has a policy` | The text names the settings that are there. Remove them at their source, or see [A device with its own policy](#a-device-with-its-own-policy) |
| `Set.ps1`: `Claude Code already has a policy in …` | A file has the rules for Claude Code. See [A device with its own policy](#a-device-with-its-own-policy) |
| Intune doesn't install an app that has the [requirement rule](#on-windows-with-intune) | Look for `bootstrapUrl` under `HKLM\SOFTWARE\Policies\Claude`. If it isn't there, `Set.ps1` hasn't run, or it stopped. Look at its result in Intune, and at the rows above |
| You changed a Remediation, and the old settings come back | The device ran its old copy. Restart it. See [After you change a Remediation](#after-you-change-a-remediation) |
| `Set.ps1` passes, but Claude Desktop doesn't offer the gateway | Look for `deploymentMode` under `HKLM\SOFTWARE\Policies\Claude`. With `1p`, Claude Desktop ignores the gateway. `Set.ps1` says so and leaves the value alone |
| Claude Desktop: `Sign-in worked, but your organization's configuration server returned no Claude Desktop settings (HTTP 404)` | The gateway doesn't let this person use Claude Desktop. The warning on **Site** says where to change that, and [Fleet lane](configuration-pages.md#fleet-lane) has the details. Publish the draft, and sign in again. The device needs no new files |
| A Mac is in Intune, but the profile doesn't arrive | Look at **Last check-in** on the device's page. If it's empty or old, the Mac hasn't asked. **Sync** reaches it only through [Apple's push service](https://learn.microsoft.com/intune/fundamentals/endpoints#apple-dependencies), which your network has to allow. In a virtual machine, push may not work at all. Ours got a profile only at a restart, some minutes after we saved it |
| `defaults read com.anthropic.claudecode` says that the domain doesn't exist | Read the managed file: `defaults read "/Library/Managed Preferences/com.anthropic.claudecode"` |
| Claude Desktop refuses sessions in WSL | On a managed device it does, until `disableWslSessions` is `false` in the [registry](https://claude.com/docs/third-party/claude-desktop/configuration#disablewslsessions). `Set.ps1` leaves this value alone |

For a platform script, Intune shows only that it failed. For a Remediation, **Device status** can also show what the
scripts wrote. The full reason is on the device, in
[the logs](https://learn.microsoft.com/intune/device-management/tools/management-extension-windows#intune-management-extension-logs) under
`C:\ProgramData\Microsoft\IntuneManagementExtension\Logs`: `AgentExecutor.log` for a platform script, and
`HealthScripts.log` for a Remediation.

Remove the cause on the device first. Then run the script again:

- **Remediation:** select **Run remediation** on the device's page in Intune. A restart of the service
  `IntuneManagementExtension` doesn't run one that isn't due.
- **Platform script:** restart the service `IntuneManagementExtension`. That doesn't help a script that has used up its
  three retries: delete it in Intune, and add it again.

You can also run the script yourself. Open PowerShell (64-bit) on the device as an administrator. If nothing stops the
script now, it writes the settings:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\Set.ps1
```

## Let your rules reach the Code tab

On **Managed policy**, your rules for Claude Code apply in a terminal and in an editor. Unless you chose Company or
Regulated in the setup, a rule such as `Read(./.env)` under **Permissions** doesn't stop anybody in the Code tab of Claude
Desktop. You can change that after every device has its files.

**If you chose Company or Regulated in the setup,** step 2 is done already. Do step 1 before people use the Code tab.

1. Check that the devices [have the files](#check-a-device) and Claude Desktop 2.9939.2 or later. Rules that are only in
   a device's own policy have to be on **Managed policy** first, because the Code tab then takes them from the gateway. A person who works on another computer over SSH in the Code
   tab needs the file on that computer too.
2. On **Managed policy**, under **Gateway lane**, set **Where these settings apply** to **Terminal, editors and Claude
   Desktop's Code tab**. Save, read the warnings on the version's page, and publish.
3. Test it on one device of each kind. Add a rule under **Never allow**, such as `Read(./.env)`, and publish. Then
   start a new session in the Code tab, and ask Claude to read a made-up `.env`. A Code tab that starts proves nothing, because it can start without your rules.

This also turns off WebSearch in all of Claude Desktop. The model and the provider in Claude Desktop don't come from
**Managed policy**, so **Model pins** don't choose the model there.

**A rule isn't a wall.** `Read(./.env)` stops Claude's own tools for files, but not a search of the whole folder in a
shell, nor a script that somebody approves. On a Mac, Claude Desktop's own sandbox blocked both in a test. On
**Managed policy**, [Shell commands and secret files](configuration-pages.md#shell-commands-and-secret-files) has the
switches for that, and what each one costs.

For your rules to reach the Code tab, Anthropic names
[four conditions](https://code.claude.com/docs/en/claude-apps-gateway-config#apply-code-settings-in-the-code-tab):

- The gateway lets people use Claude Desktop, as under "Check the gateway" [above](#before-you-start).
- Claude Desktop is 2.9939.2 or later.
- The device that runs the session has the settings for Claude Code from our files.
- That device reaches the gateway over HTTPS on a private network.

With an older Claude Desktop, don't count on your rules. If one of the last two is missing, the Code tab doesn't start, and the answer to the first prompt says why. In these cases
it starts without your rules instead, and says nothing:

- Claude Desktop brings a Claude Code before 2.1.296.
- The gateway's address is a plain `http://` one.
- A proxy in front of the gateway answers `/managed/settings` with its own 404. This happens also when all four
  conditions are met.

The gateway itself has to be 2.1.296 or later. An older one refuses such a version. To go back, choose **Terminal and
editors** and publish. If devices have the files for [only this gateway](#allow-only-this-gateway), give them the first
files before that.

## Allow only this gateway

**Site** has a second download, **Download for devices that may use only this gateway**. It appears when the active
version [lets your rules reach the Code tab](#let-your-rules-reach-the-code-tab). Without that, Claude Code's list of
providers would also stop the Cowork and Code sessions of Claude Desktop.

The files have the same names and go to the same places. They add one setting for each product:

| Product | Setting | What stops | Oldest version that obeys |
|---|---|---|---|
| Claude Code | `allowedProviders: ["gateway"]` | Every other provider: the Claude API, Amazon Bedrock, Google Cloud, Microsoft Foundry or another proxy | 2.1.285 |
| Claude Desktop | `deploymentMode` with the value `3p` | The choice of claude.ai at the sign-in | 4.16336.0 |

An older version ignores its setting and says nothing, so update the apps first.

What a person notices:

- **Claude Code without a sign-in to the gateway** refuses to start with another provider, and names the setting to
  remove, such as `CLAUDE_CODE_USE_BEDROCK`.
- **Claude Code with that sign-in** stays on the gateway and
  [ignores the other provider](https://code.claude.com/docs/en/authentication#authentication-precedence). People should
  still remove its settings, because after a sign-out Claude Code no longer starts with them.
- **Claude Desktop** offers only **Sign in with your organization**. Whoever is signed in through the gateway stays
  signed in.

What you need to know:

- **Leave out the computer that runs the gateway,** if it isn't in a container: `claude gateway` refuses to start with this
  list.
- **Everything else stays the same.** To change devices that have the first files, replace the script, the profile or the
  file with the new one. For a Remediation, see [After you change a Remediation](#after-you-change-a-remediation). To go
  back, use the first files again. They take the two settings away. In a file or a policy of your own, remove the two
  yourself.
- **Before you set the rules back to Terminal and editors,** or roll back to a version that has them there, give the
  devices the first files. Otherwise, the Cowork and Code sessions of Claude Desktop stop. The version also has to
  let Claude Desktop in: a warning on the version's page says when it doesn't.
- **When `deploymentMode` already has another value on Windows,** `Set.ps1` stops without a change and names it.
- **Linux** gets only the setting for Claude Code.

We tried this on a Mac and on Windows 11, both with Intune, with Claude Code 2.1.358 and Claude Desktop 20.12914. For
Claude Code, the other provider was Amazon Bedrock, and on the Mac, with the sign-in to the gateway, also an API key in
`ANTHROPIC_API_KEY`. We used `claude -p` on both, and a normal start on the Mac. On both, the sign-in screen of Claude
Desktop had no claude.ai, and the chat and the Code tab answered. A task (Cowork) ran on Windows.

## Change the address

Download the files again after you publish a change of the gateway's address, or of the display name or the DNS prefix on
**Site**. Take the same download as before: the first files allow other ways to use Claude again. Nothing else in the console changes them.

Devices use the old address until they have the new files, so keep it working until then. Afterwards, everybody signs in
again.

- **Windows:** replace the script in Intune. For a Remediation, see
  [After you change a Remediation](#after-you-change-a-remediation). The new `Set.ps1` replaces its own earlier values.
- **Mac:** edit the same Intune policy, choose the new file and keep the **Custom configuration profile name**, because
  Intune makes the profile's identifier from it. The Mac then replaces the profile. When we added one setting for
  Claude Code, people stayed signed in. After a change of the DNS prefix, the identifiers inside our file are others, and
  we don't know whether a new file is enough. To be safe, unassign the old policy, wait until the profile is gone, and
  create a new policy.
- **Linux:** replace the file.

## Take the settings away

First ask people to sign out: `/logout` in Claude Code, and **Log out** in the account menu of Claude Desktop. A saved sign-in can outlive the
files.

**Windows:**

1. Unassign `Set.ps1` or the Remediation. This alone changes nothing on the device, but a script that stays
   assigned can write the settings again.
2. If it was a Remediation, restart the devices, or wait until they have been on for 8 hours. Until then, a device can
   still run [its own copy](#after-you-change-a-remediation) on schedule, and write the settings again after
   `Remove.ps1`.
3. Assign `Remove.ps1` as a platform script, with the same three options as `Set.ps1`. Ours ran within a minute. If it
   doesn't, restart the device. The result is under the script's **Monitor** > **Device status**.

If a device has the settings again afterwards, its old copy ran after `Remove.ps1`. Restart the device, and add
`Remove.ps1` as a new script, because Intune doesn't repeat a platform script that succeeded.

`Remove.ps1` keeps a value that somebody changed after us, and its output names it. You can also look at `Settings` under
`HKLM\SOFTWARE\Policies\ClaudeCode` and at `bootstrapUrl` and `deploymentMode` under `HKLM\SOFTWARE\Policies\Claude`. To connect the devices again
later, unassign `Remove.ps1` and add `Set.ps1` as a new script.

**Mac:** unassign the profile. The Mac then loses it. Ours, a virtual machine, lost it at a restart some minutes later. We
don't know whether it needs the restart.

**Linux:** delete the file, or every setting in it that came from ours, also `allowedProviders`.

Afterwards, restart Claude Desktop if it was running. On Windows and on the Mac, both apps then offered their usual
sign-in with a Claude account again.
