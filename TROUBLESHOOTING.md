# AirPad Troubleshooting

## Symptoms of a stale Bluetooth pairing (the big one)

- Cursor lag that **grows the more you move** (latency readout in the Mac
  window climbing into hundreds of ms or seconds)
- Cursor (or scroll) **keeps moving after you lift your finger**
- Connection cycles: Mac connects, drops ~300ms later, repeats forever

## Cause

The Mac and the phone got **paired in the system Bluetooth settings** (as an
audio device). A Classic audio link on the same radio starves the LE link
AirPad uses, and when one side's pairing is removed but not the other's, the
key mismatch makes the connection drop right after connecting.

AirPad's own pairing (QR / PIN, trusted keys inside the apps) is completely
separate from the system pairing — it survives the fix below.

## Fix

Forget the pairing **on both sides** — removing it on only one side causes
the key mismatch:

1. **Mac**: System Settings → Bluetooth → phone → (i) → *Forget This Device*
2. **Phone**: Settings → Bluetooth → gear next to the Mac → *Forget*
3. Quit and reopen the AirPad app on both devices

## Prevention

- Do not pair the Mac and the phone in system Bluetooth at all
- If it happens accidentally, always **forget on both sides**, never one

## Early warning signs

- Phone logcat: repeated `BleServerManager: TX ack timeout` warnings
  (the app also surfaces a "degraded link" message in the UI)
- Mac app UI: "pairing mismatch" status after repeated connect/drop cycles
- Mac latency readout slowly climbing during movement

## Quick recovery recipe (any BLE weirdness)

1. Force-quit AirPad on the Mac and phone, reopen both
2. Still broken? Forget the system pairing on **both** sides (see above)
3. Still broken? `adb shell am force-stop com.diego.apppad` and relaunch
