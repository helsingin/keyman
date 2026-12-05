import { useState } from 'react'
import { Button, Callout, Checkbox, FormGroup, HTMLSelect, InputGroup, TextArea } from '@blueprintjs/core'
import type { PIVAdminRequest, PIVInventory, PIVSlot } from './lib/api'

type Props = { inventory: PIVInventory; slot?: PIVSlot; busy: boolean; managementKey: string; onAdmin: (request: PIVAdminRequest, label: string) => Promise<void> }
export function PIVAdministration({ inventory, slot, busy, managementKey, onAdmin }: Props) {
  const [destination, setDestination] = useState('')
  const [successorName, setSuccessorName] = useState('')
  const [privateKey, setPrivateKey] = useState('')
  const [acknowledge, setAcknowledge] = useState(false)
  const [action, setAction] = useState('pin')
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [repeat, setRepeat] = useState('')
  const [oldManagement, setOldManagement] = useState('')
  const [newManagement, setNewManagement] = useState('')
  const [saved, setSaved] = useState(false)
  const [confirmation, setConfirmation] = useState('')
  const serial = inventory.device.serial
  const security = inventory.security
  const empty = inventory.slots.filter(item => !item.occupied)
  async function execute(request: PIVAdminRequest, label: string) {
    try { await onAdmin(request, label) }
    finally { setCurrent(''); setNext(''); setRepeat(''); setOldManagement(''); setNewManagement(''); setSaved(false); setPrivateKey(''); setAcknowledge(false); setConfirmation('') }
  }
  function randomManagementKey() {
    const bytes = crypto.getRandomValues(new Uint8Array(32))
    setNewManagement(Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')); setSaved(false)
  }
  return <div className="piv-forms">
    {slot?.fingerprint && <details><summary>Rotate and attest this key</summary>
      <p>Generate a successor in an empty slot. The old key stays available until its replacement certificate is issued and deployed. Rotation requires your presence and management key.</p>
      <FormGroup label="Successor slot" labelFor="piv-successor"><HTMLSelect id="piv-successor" value={destination} disabled={busy} onChange={e => setDestination(e.currentTarget.value)}><option value="">Select empty slot</option>{empty.map(item => <option key={item.slot} value={item.slot}>{item.slot}</option>)}</HTMLSelect></FormGroup>
      <FormGroup label="Successor name" labelFor="piv-successor-name"><InputGroup id="piv-successor-name" value={successorName} disabled={busy} onChange={e => setSuccessorName(e.currentTarget.value)} /></FormGroup>
      <Button disabled={busy || !destination || !managementKey} onClick={() => void execute({ action: 'rotate', slot: slot.slot, fingerprint: slot.fingerprint, destination, name: successorName, managementKey }, 'Rotate key')}>Create P-384 successor</Button>
      <p>Attestation verifies on-device generation against Yubico’s roots. Imported keys cannot provide this proof.</p>
      <Button disabled={busy || slot.origin !== 'generated'} onClick={() => void execute({ action: 'attest', slot: slot.slot, fingerprint: slot.fingerprint }, 'Verify attestation')}>Verify attestation</Button>
    </details>}
    {slot && !slot.occupied && <details><summary>Import an existing P-384 private key</summary>
      <p>Import uses an empty slot with PIN and touch required. Copies outside the YubiKey may still exist.</p>
      <FormGroup label="Unencrypted PKCS#8 or EC private-key PEM" labelFor="piv-private"><TextArea id="piv-private" autoComplete="off" fill rows={5} value={privateKey} disabled={busy} onChange={e => setPrivateKey(e.currentTarget.value)} /></FormGroup>
      <Checkbox checked={acknowledge} disabled={busy} onChange={e => setAcknowledge(e.currentTarget.checked)}>I acknowledge this key has existed outside hardware.</Checkbox>
      <Button disabled={busy || !managementKey || !privateKey || !acknowledge} onClick={() => void execute({ action: 'import-key', slot: slot.slot, managementKey, privateKeyPem: privateKey, acknowledgeImport: acknowledge }, 'Import private key')}>Import into slot {slot.slot}</Button>
    </details>}
    {slot?.occupied && <details><summary>Slot administration</summary>
      {slot.certificateFingerprint && <><p>Remove the certificate from slot {slot.slot}. The private key remains on the device.</p><Button intent="warning" disabled={busy || !managementKey} onClick={() => void execute({ action: 'delete-certificate', slot: slot.slot, certificateFingerprint: slot.certificateFingerprint, managementKey }, 'Remove certificate')}>Remove certificate</Button></>}
      {slot.fingerprint && (inventory.capabilities.deleteKey ? <>
        <p>Deleting this private key is irreversible. Its certificate is managed separately.</p>
        <FormGroup label={`Type DELETE ${serial} ${slot.slot}`} labelFor="piv-delete-confirm"><InputGroup id="piv-delete-confirm" disabled={busy} value={confirmation} onChange={e => setConfirmation(e.currentTarget.value)} /></FormGroup>
        <Button intent="danger" disabled={busy || !managementKey || confirmation !== `DELETE ${serial} ${slot.slot}`} onClick={() => void execute({ action: 'delete-key', slot: slot.slot, fingerprint: slot.fingerprint, managementKey, confirmation }, 'Delete private key')}>Delete private key</Button>
      </> : <Callout>Firmware {inventory.device.firmware} cannot delete individual private keys. Rotate into an empty slot. A full PIV reset erases all PIV keys.</Callout>)}
    </details>}
    <details><summary>Device credentials and recovery</summary>
      {security && <><p>PIN attempts remaining: {security.pinRetries}. PUK attempts remaining: {security.pukRetries}. Management algorithm: {security.managementAlgorithm}.</p>
        {(security.pinDefault || security.pukDefault || security.managementKeyDefault) && <Callout intent="warning">Factory credentials still in use: {[security.pinDefault && 'PIN', security.pukDefault && 'PUK', security.managementKeyDefault && 'management key'].filter(Boolean).join(', ')}. Change each credential and save it securely before relying on this device.</Callout>}</>}
      <FormGroup label="Credential action" labelFor="piv-code-action"><HTMLSelect id="piv-code-action" disabled={busy} value={action} onChange={e => { setAction(e.currentTarget.value); setCurrent(''); setNext(''); setRepeat('') }} options={[{ value: 'pin', label: 'Change PIN' }, { value: 'puk', label: 'Change PUK' }, { value: 'unblock', label: 'Unblock PIN using PUK' }]} /></FormGroup>
      <FormGroup label={action === 'pin' ? 'Current PIN' : 'Current PUK'} labelFor="piv-current-code"><InputGroup id="piv-current-code" type="password" autoComplete="off" disabled={busy} value={current} onChange={e => setCurrent(e.currentTarget.value)} /></FormGroup>
      <FormGroup label={action === 'puk' ? 'New PUK (6–8 digits)' : 'New PIN (6–8 digits)'} labelFor="piv-new-code"><InputGroup id="piv-new-code" type="password" autoComplete="off" disabled={busy} value={next} onChange={e => setNext(e.currentTarget.value)} /></FormGroup>
      <FormGroup label="Repeat new code" labelFor="piv-repeat-code"><InputGroup id="piv-repeat-code" type="password" autoComplete="off" disabled={busy} value={repeat} onChange={e => setRepeat(e.currentTarget.value)} /></FormGroup>
      <Button disabled={busy || !current || !/^\d{6,8}$/.test(next) || next !== repeat} onClick={() => void execute({ action, currentCode: current, newCode: next }, action === 'unblock' ? 'Unblock PIN' : `Change ${action.toUpperCase()}`)}>Apply credential change</Button>
      {inventory.capabilities.aesManagement && <>
        <h4>Rotate management key to AES-256</h4>
        <FormGroup label="Current management key (hex)" labelFor="piv-old-management"><InputGroup id="piv-old-management" type="password" autoComplete="off" disabled={busy} value={oldManagement} onChange={e => setOldManagement(e.currentTarget.value)} /></FormGroup>
        <FormGroup label="New management key (64 hex characters)" labelFor="piv-new-management" helperText="Save this key in your password manager before applying. This field is cleared after the action."><InputGroup id="piv-new-management" type="password" autoComplete="off" disabled={busy} value={newManagement} onChange={e => { setNewManagement(e.currentTarget.value); setSaved(false) }} /></FormGroup>
        <Button disabled={busy} onClick={randomManagementKey}>Generate random management key</Button>{' '}
        <Button disabled={busy || !newManagement} onClick={() => { const blob = new Blob([newManagement + '\n'], { type: 'text/plain' }); const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = `piv-${serial}-management-key.txt`; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000) }}>Save new key file</Button>
        <Checkbox checked={saved} disabled={busy} onChange={e => setSaved(e.currentTarget.checked)}>I have saved the new management key securely.</Checkbox>
        <Button disabled={busy || !oldManagement || !/^[0-9a-f]{64}$/i.test(newManagement) || !saved} onClick={() => void execute({ action: 'management-key', managementKey: oldManagement, newManagementKey: newManagement }, 'Rotate management key')}>Apply AES-256 management key</Button>
      </>}
    </details>
    <Button disabled={busy} onClick={() => void execute({ action: 'history' }, 'Read local key history')}>View local key history</Button>
    <details><summary>Reset the PIV application</summary>
      <Callout intent="danger">Reset permanently erases every PIV private key and certificate and restores factory PIV credentials. The reset procedure deliberately blocks the PIN and PUK first; interruption may leave them blocked. Other YubiKey applications are unaffected.</Callout>
      <p>Current inventory: {inventory.slots.filter(item => item.occupied).length} occupied slots. Export certificates and migrate all uses before resetting.</p>
      <FormGroup label={`Type RESET ${serial}`} labelFor="piv-reset-confirm"><InputGroup id="piv-reset-confirm" disabled={busy} value={confirmation} onChange={e => setConfirmation(e.currentTarget.value)} /></FormGroup>
      <Button intent="danger" disabled={busy || confirmation !== `RESET ${serial}`} onClick={() => void execute({ action: 'reset', confirmation, snapshot: inventory.snapshot }, 'Reset PIV application')}>Erase all PIV keys and reset credentials</Button>
    </details>
  </div>
}
