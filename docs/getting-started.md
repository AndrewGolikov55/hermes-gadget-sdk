# Getting started

Choose how you want to use Hermes Gadget. A board connects to your own Hermes Agent. The desktop simulator can also run a scripted demo without Hermes.

| Your starting point | Guide | What you need |
|---|---|---|
| I have a supported board | [Set up a board](setup-board.md) | Chrome or Edge on a computer, a USB data cable, 2.4 GHz Wi-Fi, and Hermes |
| I want to try it on my computer | [Try the simulator](desktop.md) | Python 3.11+, CMake 3.16+, and a C++17 compiler |
| I have a Raspberry Pi | [Run a Linux gadget](linux.md) | Pi 4 or 5, 64-bit Raspberry Pi OS Lite Trixie, and Hermes; optional USB audio |
| I want to build with the SDK | [Development](development.md) | A repository checkout and the tools for the part you want to change |

[Features](features.md) lists what the gadget does and which boards support each part.

Board setup uses prebuilt firmware. You do not need Python, CMake, or a compiler on the computer that flashes it.

## Connect your Hermes

<a id="3-connect-to-hermes"></a>

[Connect Hermes](connect-hermes.md) explains plugin installation, pairing, and speech configuration. Follow it when you want real agent replies, either on a board or in the simulator.

The scripted demo echoes messages. It does not run an agent or understand speech.

## Use your gadget

[Talk, type, and interrupt](using-gadget.md) covers everyday controls. For an existing device, see [change Wi-Fi or update firmware](setup-board.md#manage-an-existing-gadget).

## Find help

[Troubleshooting](troubleshooting.md) covers build failures, connection problems, pairing, and missing audio. The browser installer can save a diagnostics report without installing Python.

## Build with the SDK

- [Customize the face](faces.md).
- [Add a board, actions, or sensors](porting.md).
- [Run the tests](development.md#test-suites).
- Read the [architecture](architecture.md), [protocol](protocol.md), and [Hermes integration reference](hermes-integration.md).

## Cardputer v1.1 · optional SD outbox

This experimental build needs this branch's Gadget plugin, a paired device and
Hermes Agent 1.1.2 with native session admission. Set `GADGET_OUTBOX=1` in the
gateway environment only after testing that combination in a separate profile.
Keep the usual TLS, authentication and pairing requirements. Reconnect after
pairing. Both ends must negotiate the extension for the original destination.
The tested route is the owner's default profile. Other profiles may lack the
Hermes routing hook. See [protocol](protocol.md#optional-cardputer-outbox-v1).

Insert a FAT microSD with free space and reconnect. On the first offer open
Settings with Tab or Fn+Enter, select **SD outbox** and press Enter. You can
also enable it later. Until enabled, or with an unconfigured device and no
card, use the regular online controls. A previously configured device retries
a missing card. Check the status before relying on offline capture.

- Type up to 256 characters. Ctrl+Space switches layouts as before. After 500 ms
  of inactivity the editor saves one draft. Enter commits a message. Fn+Esc
  cancels the edit. An offline slash command stays in the editor.
- Hold G0 to record for up to 60 seconds. Release to save. Wait for **Saved**
  before switching off. A stalled card or a gap in capture can prevent saving.
  **Not saved** means you should keep the editor open or repeat the recording.
- The **Queue** count includes the item in transit and excludes the draft. **Accepted**
  means Hermes has a matching admission. Processing and replies can come later.
  The gadget doesn't keep a local conversation history.
- If the connection drops, the oldest item goes first after reconnect. Recorded
  audio uses file transcription on replay. A lost receipt prompts a status query.
  **Unconfirmed** can mean Hermes already acted, e.g. on a clarification.
  Later messages stay behind it. Verify the action in Hermes. In Settings,
  **Check delivery** requests status. **Delete local copy** requires two presses.
  Removing a local copy cannot cancel a task. Never repeat it without checking.
- Keep the original device, pairing, profile, server and card. Files in
  `/HGOUTBOX` use a device-local AES-GCM key. Resetting storage can make them
  unreadable. Disabling the option leaves pending files in place. Return to the
  original setup to resume. Do not move, edit or rename files. Protect physical
  access to the device. A backup of flash can include keys.

See the [hardware checklist](hardware-validation.md#cardputer-v11-outbox).
