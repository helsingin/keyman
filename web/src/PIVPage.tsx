import { useEffect, useState } from 'react'
import { Button, Callout, FormGroup, HTMLSelect, InputGroup, TextArea } from '@blueprintjs/core'
import { api } from './lib/api'
import { PIVAdministration } from './PIVAdministration'
import type { PIVAdminRequest, PIVDevice, PIVInventory } from './lib/api'

export function PIVPage() {
  const [devices, setDevices] = useState<PIVDevice[]>([])
  const [inventory, setInventory] = useState<PIVInventory | null>(null)
  const [credentialEpoch, setCredentialEpoch] = useState(0)
  const [name, setName] = useState('')
  const [slotID, setSlotID] = useState('')
  const [pin, setPIN] = useState('')
  const [managementKey, setManagementKey] = useState('')
  const [commonName, setCommonName] = useState('')
  const [dnsNames, setDNSNames] = useState('')
  const [certificate, setCertificate] = useState('')
  const [message, setMessage] = useState('Keyman signing proof')
  const [output, setOutput] = useState('')
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')
  const [working, setWorking] = useState('')
  const slot = inventory?.slots.find((item) => item.slot === slotID)
  const busy = working !== ''
  const canSign = slot?.algorithm === 'ecdsa-p384' && !!slot.fingerprint

  async function run(label: string, operation: () => Promise<void>) {
    setWorking(label); setError(''); setNotice(''); setOutput('')
    try { await operation() }
    catch (err) { setError(err instanceof Error ? err.message : String(err)); setInventory(null); setSlotID('') }
    finally { setWorking(''); setPIN(''); setManagementKey(''); setCredentialEpoch(value => value + 1) }
  }

  async function discover() {
    await run('Finding devices', async () => {
      setInventory(null); setSlotID(''); setName(''); setDevices([])
      const found = await api.pivDevices()
      setDevices(found)
      if (found.length === 0) setNotice('No YubiKey PIV reader found. Connect a key with its smart-card interface enabled, then refresh.')
    })
  }

  async function inspect(serial: number) {
    await run('Reading slots', async () => {
      setInventory(null); setSlotID(''); setName(''); setCertificate('')
      setInventory(await api.pivInspect(serial))
    })
  }

  useEffect(() => { void discover() }, [])

  async function generate() {
    if (!inventory || !slot || slot.occupied) return
    await run('Generating P-384 key', async () => {
      await api.pivAdmin(inventory.device.serial, { action: 'generate', slot: slot.slot, managementKey, name })
      setInventory(await api.pivInspect(inventory.device.serial))
      setNotice(`P-384 key created in slot ${slot.slot}. Next: create a CSR and import the issued certificate.`)
    })
  }

  async function csr() {
    if (!inventory || !slot?.fingerprint) return
    await run('Creating CSR — touch the YubiKey when it blinks', async () => {
      const result = await api.pivCSR(inventory.device.serial, {
        slot: slot.slot, fingerprint: slot.fingerprint!, pin, commonName,
        dnsNames: dnsNames.split(',').map((name) => name.trim()).filter(Boolean),
      })
      setOutput(result.pem); setNotice('CSR signed with the PIV key. Submit it to your certificate authority.')
    })
  }

  async function sign() {
    if (!inventory || !slot?.fingerprint || !slot.publicKeyPem) return
    await run('Signing — touch the YubiKey when it blinks', async () => {
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-384', new TextEncoder().encode(message)))
      const result = await api.pivSign(inventory.device.serial, {
        slot: slot.slot, fingerprint: slot.fingerprint!, pin,
        digestBase64: btoa(String.fromCharCode(...digest)),
      })
      setOutput(result.signatureBase64)
      setNotice('SHA-384 digest signed. The server verified the ECDSA signature against the selected public key. Output is a base64-encoded DER signature.')
    })
  }

  async function importCert() {
    if (!inventory || !slot?.fingerprint) return
    await run('Importing certificate', async () => {
      await api.pivImport(inventory.device.serial, { slot: slot.slot, fingerprint: slot.fingerprint!, managementKey, pem: certificate })
      setCertificate('')
      setNotice('Matching certificate imported. Refresh this device to read it back.')
      // Invalidate the previous certificate display until an explicit refresh.
      setInventory(null); setSlotID('')
    })
  }

  async function admin(request: PIVAdminRequest, label: string) {
    if (!inventory) return
    await run(label, async () => {
      const result = await api.pivAdmin(inventory.device.serial, request)
      setOutput(JSON.stringify(result, null, 2))
      setInventory(await api.pivInspect(inventory.device.serial))
      if (request.action === 'rotate') setSlotID(request.destination || '')
      setNotice(`${label} completed.`)
    })
  }
  function download(filename: string, value: string) {
    const url = URL.createObjectURL(new Blob([value], { type: 'application/x-pem-file' }))
    const link = document.createElement('a'); link.href = url; link.download = filename; link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  return <section className="hsm-panel work-panel piv-panel">
    <div className="piv-heading"><div><span className="eyebrow">YubiKey PIV</span><h2>Portable signing keys</h2></div>
      <Button icon="refresh" disabled={busy} onClick={() => void discover()}>Refresh devices</Button></div>
    <p>New keys use ECDSA P-384. This is a transitional classical algorithm, not post-quantum protection. Existing P-256 keys can be inspected; this integration does not create them.</p>
    {error && <Callout intent="danger" title="Operation failed">{error} No automatic retry was made. Inspect the device before retrying an interrupted write.</Callout>}
    {notice && <Callout intent="success">{notice}</Callout>}
    {busy && <Callout intent="primary">{working}</Callout>}
    <div className="piv-devices">{devices.map((device) => <Button key={device.reader} disabled={busy || !!device.error} active={inventory?.device.serial === device.serial} onClick={() => void inspect(device.serial)}>
      {device.serial ? `${device.serial} · firmware ${device.firmware}` : device.reader}{device.error ? ` — ${device.error}` : ''}
    </Button>)}</div>
    {inventory && <>
      <h3>Device {inventory.device.serial} · firmware {inventory.device.firmware}</h3>
      <FormGroup label="PIV slot" labelFor="piv-slot"><HTMLSelect id="piv-slot" fill value={slotID} disabled={busy} onChange={(event) => {
        setSlotID(event.currentTarget.value); setName(inventory.slots.find(item => item.slot === event.currentTarget.value)?.name || ''); setPIN(''); setManagementKey(''); setCertificate(''); setOutput(''); setNotice(''); setError('')
      }}>
        <option value="">Select a slot</option>
        {inventory.slots.map((item) => <option key={item.slot} value={item.slot}>{item.slot}{item.name ? ` · ${item.name}` : ''} · {item.occupied ? item.algorithm || 'certificate only' : 'empty'}{item.certificatePem ? ' · certificate' : ''}</option>)}
      </HTMLSelect></FormGroup>
      {slot && <>
        <FormGroup label="Key name" labelFor="piv-name" helperText="Stored locally and bound to this device, slot, and key fingerprint."><InputGroup id="piv-name" value={name} disabled={busy} onChange={event => setName(event.currentTarget.value)} /></FormGroup>
        {slot.fingerprint && <Button disabled={busy} onClick={() => void admin({ action: 'name', slot: slot.slot, fingerprint: slot.fingerprint, name }, 'Save key name')}>Save name</Button>}
        {slot.fingerprint && <div className="piv-facts"><p>Public-key fingerprint (SHA-256): <code>{slot.fingerprint}</code></p>
          <p>Origin: {slot.origin || 'unknown'} · PIN: {slot.pinPolicy || 'unknown'} · Touch: {slot.touchPolicy || 'unknown'}</p></div>}
        {slot.publicKeyPem && <details><summary>Public key</summary><pre>{slot.publicKeyPem}</pre><Button onClick={() => download(`piv-${inventory.device.serial}-${slot.slot}-public.pem`, slot.publicKeyPem!)}>Download public key</Button></details>}
        {slot.certificatePem && <details><summary>Certificate {slot.certificateMatches ? '(matches key)' : '(does not match key)'}</summary><p>{slot.certificateSubject}</p><p>Issuer: {slot.certificateIssuer}</p><p>Valid: {slot.certificateNotBefore} – {slot.certificateNotAfter}</p><pre>{slot.certificatePem}</pre><Button onClick={() => download(`piv-${inventory.device.serial}-${slot.slot}-certificate.pem`, slot.certificatePem!)}>Download certificate</Button></details>}
        {<FormGroup label="Management key (hex)" labelFor="piv-management" helperText="Required for key generation or certificate import. Cleared after each action.">
          <InputGroup id="piv-management" type="password" autoComplete="off" value={managementKey} disabled={busy} onChange={(event) => setManagementKey(event.currentTarget.value)} />
        </FormGroup>}
        {!slot.occupied && <Button intent="primary" disabled={busy || !managementKey} onClick={() => void generate()}>Create P-384 key in slot {slot.slot}</Button>}
        {slot.occupied && !canSign && <Callout>This slot is reserved. Signing supports P-384 keys. Rotate an older key into a new P-384 slot, then obtain a replacement certificate.</Callout>}
        {canSign && <div className="piv-forms">
          <FormGroup label="PIV PIN" labelFor="piv-pin" helperText="Used for this action only. Touch the key when it blinks."><InputGroup id="piv-pin" type="password" autoComplete="off" disabled={busy} value={pin} onChange={(event) => setPIN(event.currentTarget.value)} /></FormGroup>
          <FormGroup label="CSR common name" labelFor="piv-cn"><InputGroup id="piv-cn" value={commonName} disabled={busy} onChange={(event) => setCommonName(event.currentTarget.value)} /></FormGroup>
          <FormGroup label="DNS names (comma separated)" labelFor="piv-dns"><InputGroup id="piv-dns" value={dnsNames} disabled={busy} onChange={(event) => setDNSNames(event.currentTarget.value)} /></FormGroup>
          <Button disabled={busy || !pin || !commonName.trim()} onClick={() => void csr()}>Create CSR</Button>
          <FormGroup label="Message to sign" labelFor="piv-message"><TextArea id="piv-message" fill disabled={busy} value={message} onChange={(event) => setMessage(event.currentTarget.value)} /></FormGroup>
          <Button disabled={busy || !pin} onClick={() => void sign()}>Sign and verify</Button>
        </div>}
        {slot.fingerprint && <div className="piv-forms"><FormGroup label="Issued certificate (PEM)" labelFor="piv-cert" helperText="One certificate matching this key. Import replaces the slot’s previous certificate, preserving its key."><TextArea id="piv-cert" fill rows={5} disabled={busy} value={certificate} onChange={(event) => setCertificate(event.currentTarget.value)} /></FormGroup>
          <Button disabled={busy || !managementKey || !certificate.trim()} onClick={() => void importCert()}>Import matching certificate</Button></div>}
      </>}
      <PIVAdministration key={`${inventory.device.serial}-${slotID}-${credentialEpoch}`} inventory={inventory} slot={slot} busy={busy} managementKey={managementKey} onAdmin={admin} />
    </>}
    {output && <FormGroup label="Result" labelFor="piv-result"><TextArea id="piv-result" fill readOnly rows={8} value={output} /></FormGroup>}
  </section>
}
