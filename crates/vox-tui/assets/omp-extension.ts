// vox — Oh My Pi native extension (ADR-029).
// The session owns this capability. The daemon cannot select a different session through it.
import { createServer } from "node:net"
import { createHash, randomBytes, timingSafeEqual } from "node:crypto"
import { mkdtempSync, chmodSync, unlinkSync, rmdirSync, openSync, closeSync, readFileSync, fsyncSync, fstatSync, constants } from "node:fs"
import { spawn } from "node:child_process"
import { join, isAbsolute, dirname } from "node:path"
import { tmpdir } from "node:os"
import { StringDecoder } from "node:string_decoder"
import { AsyncJobManager } from "@oh-my-pi/pi-coding-agent/async/job-manager"

const VOX_NODE = "@VOX_NODE@"
const MAX_FRAME = 64 << 10
const MAX_OUTPUT = 4 << 20
const MAX_CONNECTIONS = 8
const REQUEST_WITHIN_MS = 30000
const MAX_NOTICES = 128
const MAX_POISONED_SESSIONS = 128
const MAX_TOOL_PERMITS = 256
const WAKE_TYPE = "vox-neutral-wake"
const WAKE_PREFIX = "vox-wake:"
const CONTEXT_STAGED = "vox-context-staged"
const CONTEXT_ACCEPTED = "vox-context-accepted"
const SEMANTIC_RECORD = 1 << 20
const SEMANTIC_CHUNK = 24 << 10
const SEMANTIC_SNAPSHOT = 2 << 20
const MEDIA_LIMIT = 512 << 10
const MEDIA_TOTAL = 8 << 20
const IDENTITY_TYPE = "vox-identity"



export default function vox(pi) {
  let ctx = null, session = null, route = randomBytes(32).toString("hex")
  let generation = 0, listening = false, stopped = false, registration = null
  let lastName = null, confirmed = false, refusal = null, readyNode = false
  let watcher = null, instance = null, generationRef = null, watcherReady = null, watcherFailed = false
  let ownership = Promise.resolve(), retryTimer = null, retryStep = 0, mismatchEpisode = false
  let commandId = 0, commands = new Map(), installPending = null, revokePending = null
  let availabilityEpoch = 0, successorPending = false
  let reconcileSerial = 0, ownershipNotice = false, unavailableNotice = false, installed = false
  let reconnectingNotice = false
  let cleanupCertain = true
  const token = randomBytes(32).toString("hex")
  const expected = Buffer.from(token)
  const notices = new Map(), materializations = new Map()
  const poisonedSessions = new Set()
  let poisonOverflow = false
  let operation = null, providerActive = 0, transitionFence = null
  let identityPin = null, watcherFingerprint = null, accountIdentity = null, configIdentity = null
  let bootstrap = null, bootstrapConsumed = false, bootstrapWork = null, proposedIdentity = null
  let forkParent = null
  const activeToolPermits = new Map()
  let observedToolSlots = 0

  const dir = mkdtempSync(join(tmpdir(), "vox-omp-"))
  chmodSync(dir, 0o700)
  const socketPath = join(dir, "bridge.sock")
  // The kernel closes this pipe even after SIGKILL. The helper removes only this owned socket
  // and its empty private directory; it does not launch a harness or handle room content.
  // An orderly shutdown closes the pipe itself, so a long-lived OMP process does not keep one
  // waiting helper per ended session.
  let cleanupHelper = null
  try {
    cleanupHelper = spawn("/bin/sh", ["-c", "read _; rm -f -- \"$1/bridge.sock\"; rmdir -- \"$1\"", "vox-omp-cleanup", dir],
      { detached: true, stdio: ["pipe", "ignore", "ignore"] })
    cleanupHelper.on("error", () => {})
    cleanupHelper.stdin.on("error", () => {})
    cleanupHelper.unref()
  } catch {}
  const sockets = new Set(), followers = new Set(), children = new Set(), tools = new Map()
  const semanticFollowers = new Map(), media = new Map()
  let semanticGeneration = 0, semanticReset = null, mediaBytes = 0, activeMessage = null
  let jobState = new Map()
  let liveMessage = null, semanticTimer = null, semanticPendingBytes = 0
  // Live assistant messages a follower was shown in part: only these need an empty final.
  const semanticPending = new Map(), partialMessages = new Set()

  // OMP provides PI_SESSION_ID in its tool environment. Node identity is shared by this
  // installed extension, not inferred from a parent harness's environment.
  process.env.VOX_NODE = VOX_NODE
  const current = () => !stopped && ctx?.mode === "tui" && ctx?.agent.kind === "main"
    && installed
    && ctx?.sessionManager.getSessionId() === session && !!session
    && !!transitionFence && branchMatches(ctx.sessionManager, transitionFence)
  function isPoisoned() { return poisonOverflow || poisonedSessions.has(session) }
  function poisonSession(id) {
    if (typeof id !== "string" || !id || (!poisonedSessions.has(id) && poisonedSessions.size >= MAX_POISONED_SESSIONS)) {
      if (!poisonOverflow) report("delivery is uncertain; start a new native OMP conversation to use Vox. Restarting or resuming cannot confirm earlier delivery")
      poisonOverflow = true
      return
    }
    if (poisonedSessions.has(id)) return
    poisonedSessions.add(id)
    report("delivery in this conversation is uncertain; start a new native OMP conversation to use Vox. Restarting or resuming cannot confirm earlier delivery")
  }
  const env = () => {
    const e = { ...process.env, VOX_NODE, VOX_HARNESS: "omp", VOX_SESSION: session,
      VOX_OPENCODE_WAKE_SOCKET: socketPath, VOX_OPENCODE_WAKE_TOKEN: token,
      VOX_OPENCODE_MIRROR_SOCKET: socketPath, VOX_OPENCODE_ATTENTION_SOCKET: socketPath,
      VOX_OPENCODE_ATTENTION_TOKEN: token, VOX_OPENCODE_ATTENTION_ROUTE: route,
      VOX_OMP_INSTANCE: instance || "", VOX_OMP_GENERATION: generationRef || "" }
    for (const k of ["CODEX_THREAD_ID", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_ENTRYPOINT",
      "CLAUDE_CODE_MESSAGING_SOCKET", "CLAUDE_CODE_MESSAGING_TOKEN", "OPENCODE_SESSION_ID", "VOX_OPENCODE_HEADLESS",
      "PI_SESSION_ID", "PI_SESSION_FILE", "PI_TOOL_CALL_ID"]) delete e[k]
    return e
  }
  function branchMatches(manager, stamp) {
    const branch = manager.getBranch()
    return resetBoundary(branch) === stamp.reset && ancestryMatches(branch, stamp)
  }
  function ancestryMatches(branch, stamp) {
    const anchor = stamp.leaf === null ? -1 : branch.findIndex(entry => entry.id === stamp.leaf)
    return (stamp.leaf === null || anchor !== -1)
      && !branch.slice(anchor + 1).some(entry => stamp.existing.has(entry.id))
  }
  function resetBoundary(branch) {
    for (let index = branch.length - 1; index >= 0; index--) {
      if (branch[index].type === "reset_boundary") return branch[index].id
    }
    return null
  }
  function fence() {
    const manager = ctx?.sessionManager
    if (!current() || !manager) return null
    const leaf = manager.getLeafId()
    return { session, generation, leaf, reset: resetBoundary(manager.getBranch()) }
  }
  function fenced(f, branch = null) {
    if (!f || !current() || session !== f.session || generation !== f.generation) return false
    branch ??= ctx.sessionManager.getBranch()
    return resetBoundary(branch) === f.reset
      && (f.leaf === null || branch.some(entry => entry.id === f.leaf))
  }
  function identityRecord(entries) {
    let pin = null
    const ids = new Set(), proposals = new Set()
    for (const entry of entries) {
      if (entry.type !== "custom" || entry.customType !== IDENTITY_TYPE) continue
      const data = entry.data, origin = data?.provenance
      if (typeof entry.id !== "string" || !entry.id || ids.has(entry.id)
        || data?.version !== 1 || !/^[a-z2-7]{51}[aq]$/.test(data.fingerprint)
        || !/^[0-9a-f]{64}$/.test(data.proposal) || proposals.has(data.proposal)
        || !(origin?.kind === "explicit-unknown" || (origin?.kind === "inherited"
          && typeof origin.session === "string" && origin.session
          && typeof origin.entry === "string" && origin.entry
          && typeof origin.file === "string" && isAbsolute(origin.file)))) {
        throw new Error("malformed native Vox identity; start a new conversation")
      }
      ids.add(entry.id); proposals.add(data.proposal)
      if (pin && pin.data.fingerprint !== data.fingerprint)
        throw new Error("conflicting native Vox identities; start a new conversation")
      pin ??= entry
    }
    return pin
  }
  function nativeHeaderLine(line) {
    if (typeof line !== "string" || Buffer.byteLength(line) + 1 > 1024 * 1024)
      throw new Error("native conversation header exceeds its bound or is missing")
    return JSON.parse(line)
  }
  function nativeTitleSlot(value, line) {
    // Installed 19.4.1 UH/k writes exactly 256 UTF-8 bytes including LF. Reconstruct
    // its versioned schema to reject unknown/duplicate fields, not arbitrary metadata.
    if (Buffer.byteLength(line) + 1 !== 256 || value.v !== 1
      || typeof value.title !== "string" || typeof value.updatedAt !== "string"
      || typeof value.pad !== "string" || !/^ *$/.test(value.pad)
      || (Object.hasOwn(value, "source") && value.source !== "auto" && value.source !== "user"))
      throw new Error("native title slot is malformed or unsupported")
    const title = Object.hasOwn(value, "source")
      ? { type: "title", v: 1, title: value.title, source: value.source, updatedAt: value.updatedAt, pad: value.pad }
      : { type: "title", v: 1, title: value.title, updatedAt: value.updatedAt, pad: value.pad }
    if (JSON.stringify(title) !== line) throw new Error("native title slot is malformed or unsupported")
  }
  function nativeFile(file, id) {
    if (typeof file !== "string" || !isAbsolute(file)) throw new Error("Vox binding requires a persistent native conversation")
    const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
    try {
      const metadata = fstatSync(fd)
      if (!metadata.isFile() || metadata.uid !== process.geteuid() || metadata.nlink !== 1)
        throw new Error("native conversation ownership is invalid")
      // OMP flush drains its actual writer and propagates latched errors. An explicit fsync
      // additionally establishes durability; an in-memory getEntries hit is not a durable pin.
      fsyncSync(fd)
      const text = readFileSync(fd, "utf8")
      const parent = openSync(dirname(file), constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
      try { fsyncSync(parent) } finally { closeSync(parent) }
      if (!text.endsWith("\n")) throw new Error("native conversation has an incomplete record")
      const lines = text.slice(0, -1).split("\n")
      let index = 0
      let header = nativeHeaderLine(lines[index++])
      if (header?.type === "title") {
        nativeTitleSlot(header, lines[0])
        header = nativeHeaderLine(lines[index++])
      }
      if (header?.type !== "session" || header.id !== id
        || (Object.hasOwn(header, "version") && ![1, 2, 3].includes(header.version)))
        throw new Error("native conversation ID or header version is ambiguous or changed")
      const entries = []
      for (; index < lines.length; index++) {
        const entry = JSON.parse(lines[index])
        if (entry?.type === "session" || entry?.type === "title")
          throw new Error("ambiguous native conversation header")
        entries.push(entry)
      }
      identityRecord(entries)
      return { header, entries }
    } finally { closeSync(fd) }
  }
  function descriptor(file, entry) {
    return { file, entry: entry.id, proposal: entry.data.proposal, fingerprint: entry.data.fingerprint }
  }
  function exactNative(pin, id) {
    const { entries } = nativeFile(pin.file, id)
    const exact = entries.filter(entry => entry.id === pin.entry)
    if (exact.length !== 1 || exact[0].type !== "custom" || exact[0].customType !== IDENTITY_TYPE
      || exact[0].data?.proposal !== pin.proposal || exact[0].data?.fingerprint !== pin.fingerprint)
      throw new Error("the exact native Vox identity was not persisted")
  }
  function identityReady() {
    // This is a lifecycle observation, not mutation authority. Actual content operations,
    // installs and native-tool permits revalidate all durable entries under the Rust fence.
    return !!identityPin && identityPin.fingerprint === watcherFingerprint && current()
      && ctx.sessionManager.getSessionFile() === identityPin.file
  }
  function invalidateBootstrap() {
    bootstrap = null; bootstrapConsumed = false; proposedIdentity = null
    // In-memory invalidation is immediate; the helper serializes private-file retirement
    // with every other ownership mutation. A queued old request cannot cross this boundary.
    if (watcher) void watcherCommand({ op: "retire-bootstrap" }).catch(() => {})
  }
  function liveBinding(tuple) {
    return !!tuple && bootstrap === tuple && current() && tuple.session === session
      && tuple.transition === generation && tuple.route === route && tuple.instance === instance
      && tuple.account === accountIdentity && tuple.config === configIdentity
  }
  async function checkedFingerprint(stamp, serial, owner) {
    const value = await watcherCommand({ op: "identity" }).catch(error => {
      if (error.reason === "invalid") error.temporary = true
      throw error
    })
    if (!current() || generation !== stamp || reconcileSerial !== serial || instance !== owner)
      throw new Error("native conversation or watcher changed during binding")
    if (!/^[a-z2-7]{51}[aq]$/.test(value.fingerprint)) throw new Error("full node fingerprint is unavailable")
    watcherFingerprint = value.fingerprint
    return value.fingerprint
  }
  async function persistIdentity(entry, stamp, serial, owner) {
    const manager = ctx.sessionManager, id = session, file = manager.getSessionFile()
    if (typeof manager.ensureOnDisk !== "function" || typeof manager.flush !== "function" || !file)
      throw new Error("supported persistent native OMP storage is required")
    await manager.ensureOnDisk()
    await manager.flush()
    if (!current() || generation !== stamp || reconcileSerial !== serial || instance !== owner
      || manager.getSessionId() !== id || manager.getSessionFile() !== file)
      throw new Error("native conversation changed during persistence")
    const pin = descriptor(file, entry)
    exactNative(pin, id)
    const fp = await checkedFingerprint(stamp, serial, owner)
    if (fp !== pin.fingerprint) throw new Error(`identity refused: expected ${pin.fingerprint}, current ${fp}; start a new conversation`)
    await watcherCommand({ op: "verify", session: id, pin })
    if (!current() || generation !== stamp || reconcileSerial !== serial || instance !== owner)
      throw new Error("native conversation changed after durable readback")
    exactNative(pin, id)
    return pin
  }
  function appendIdentity(fingerprint, provenance) {
    const proposal = randomBytes(32).toString("hex")
    pi.appendEntry(IDENTITY_TYPE, { version: 1, fingerprint, proposal, provenance })
    // Native pi.appendEntry intentionally discards the returned ID. getEntries is the supported
    // all-entry API, including records outside the selected tree or before /clear.
    const matches = ctx.sessionManager.getEntries().filter(entry => entry.type === "custom"
      && entry.customType === IDENTITY_TYPE && entry.data?.proposal === proposal)
    identityRecord(ctx.sessionManager.getEntries())
    if (matches.length !== 1 || matches[0].data.fingerprint !== fingerprint)
      throw new Error("native OMP did not return one uniquely proposed identity record")
    return matches[0]
  }
  async function prepareIdentity(serial, stamp, parent) {
    const manager = ctx.sessionManager, id = session, owner = instance
    if (typeof manager.getEntries !== "function" || typeof manager.ensureOnDisk !== "function"
      || typeof manager.flush !== "function" || !manager.getSessionFile())
      throw new Error("Vox requires the supported persistent native OMP session API")
    const fp = await checkedFingerprint(stamp, serial, owner)
    await manager.ensureOnDisk()
    await manager.flush()
    if (!current() || reconcileSerial !== serial || generation !== stamp || instance !== owner)
      throw new Error("native conversation changed during identity discovery")
    const native = nativeFile(manager.getSessionFile(), id)
    let entry = identityRecord(manager.getEntries())
    if (parent) {
      if (!parent.pin) throw new Error("fork ancestry has no verified durable Vox identity; return to the parent conversation")
      exactNative(parent.pin, parent.session)
      if (native.header.parentSession !== parent.pin.file && native.header.parentSession !== parent.session)
        throw new Error("native fork provenance is missing or ambiguous")
      if (parent.pin.fingerprint !== fp || (entry && entry.data.fingerprint !== parent.pin.fingerprint))
        throw new Error(`fork identity refused: expected ${parent.pin.fingerprint}, current ${fp}`)
      entry ??= appendIdentity(fp, { kind: "inherited", session: parent.session,
        file: parent.pin.file, entry: parent.pin.entry })
    }
    if (entry) {
      identityPin = await persistIdentity(entry, stamp, serial, owner)
      return true
    }
    if (native.header.parentSession || native.header.inheritedThroughEntryId)
      throw new Error("known native fork ancestry is unpinned; Vox refuses a new identity binding")
    const tuple = { account: accountIdentity, config: configIdentity, session: id, fingerprint: fp,
      instance: owner, endpoint: socketPath, token, route, transition: stamp, challenge: randomBytes(32).toString("hex") }
    await watcherCommand({ op: "bootstrap", binding: tuple })
    if (!current() || reconcileSerial !== serial || generation !== stamp || instance !== owner)
      throw new Error("native conversation changed during binding discovery")
    bootstrap = tuple
    report(`prior identity and ancestry are unknown; no historical continuity is claimed. To explicitly bind this conversation once, run: vox agent session bind '${id.replace(/'/g, "'\\''")}' --fingerprint ${fp}`)
    return false
  }
  async function bindBootstrap(message) {
    const tuple = bootstrap, supplied = message.binding
    const keys = ["account", "config", "session", "fingerprint", "instance", "endpoint", "token", "route", "transition", "challenge"]
    if (message.explicit !== true || !liveBinding(tuple) || !supplied
      || Object.keys(supplied).length !== keys.length || keys.some(key => supplied[key] !== tuple[key]))
      throw new Error("binding challenge is stale or does not match the exact live tuple")
    if (bootstrapWork) return bootstrapWork
    const serial = reconcileSerial, stamp = generation, owner = instance
    const work = (async () => {
      const fp = await checkedFingerprint(stamp, serial, owner)
      if (!liveBinding(tuple) || fp !== tuple.fingerprint) throw new Error("node identity or binding transition changed")
      const existing = identityRecord(ctx.sessionManager.getEntries())
      if (bootstrapConsumed) {
        if (!identityPin || !existing || identityPin.fingerprint !== fp) throw new Error("binding retry no longer matches")
        exactNative(identityPin, session)
        await watcherCommand({ op: "verify", session, pin: identityPin })
      } else {
        if (existing && (!proposedIdentity || existing.id !== proposedIdentity.id
          || existing.data.proposal !== proposedIdentity.data.proposal))
          throw new Error("an existing native identity cannot be replaced")
        proposedIdentity ??= appendIdentity(fp, { kind: "explicit-unknown" })
        const pin = await persistIdentity(proposedIdentity, stamp, serial, owner)
        if (!liveBinding(tuple)) throw new Error("binding transition changed after persistence")
        identityPin = pin
        bootstrapConsumed = true
      }
      if (!liveBinding(tuple)) throw new Error("binding acknowledgement belongs to a retired transition")
      return { status: "bound", fingerprint: fp }
    })()
    bootstrapWork = work
    try { return await work } finally { if (bootstrapWork === work) bootstrapWork = null }
  }
  function neutral(record) {
    pi.sendMessage({ customType: WAKE_TYPE, content: WAKE_PREFIX + record.id,
      display: false, attribution: "agent" }, { deliverAs: "aside" })
  }
  function retireNotice(record) {
    if (record.state === "cancelled" && record.source === "drive") {
      const frame = JSON.stringify({ type: "discard", id: record.id }) + "\n"
      for (const follower of followers) {
        if (follower.writableLength + Buffer.byteLength(frame) > MAX_OUTPUT) follower.destroy()
        else follower.write(frame)
      }
    }
    notices.delete(record.id)
  }
  function reconcileQueued() {
    if (!current()) {
      for (const record of notices.values()) {
        if (record.state === "queued") { record.state = "cancelled"; retireNotice(record) }
      }
      return
    }
    const branch = ctx.sessionManager.getBranch()
    for (const record of notices.values()) {
      if (record.state === "committed" || record.state === "cancelled") {
        retireNotice(record)
        continue
      }
      if (record.state !== "queued") continue
      const isWake = entry => entry.type === "custom_message"
        && entry.customType === WAKE_TYPE && entry.content === WAKE_PREFIX + record.id
      const wake = branch.find(isWake)
      // Absence alone is not a discard: sendMessage may still be normalizing or
      // waiting in OMP's native aside queue. A reset, lost ancestry, or a wake
      // known to have left the active branch is a definitive boundary.
      if (!fenced(record.fence, branch) || (!wake
        && (record.entry || ctx.sessionManager.getEntries().some(isWake)))) record.state = "cancelled"
      else if (wake) record.entry = wake.id
      // Accepted history is reconstructed from native entries, not this live queue.
      if (record.state === "committed" || record.state === "cancelled") retireNotice(record)
    }
  }
  function queueBusy() {
    reconcileQueued()
    return [...notices.values()].some(record =>
      record.state === "queued" || record.state === "preparing" || record.state === "dispatched")
  }
  function admissionAvailable() {
    if (operation) return false
    let retained = 0
    for (const record of notices.values()) {
      if (record.state === "committed" || record.state === "cancelled") continue
      if (record.state === "queued" || record.state === "preparing" || record.state === "dispatched") return false
      retained++
    }
    return retained < MAX_NOTICES
  }
  function queue(id, source, text) {
    if (queueBusy() || notices.has(id) || notices.size >= MAX_NOTICES || operation || !identityReady() || !generationRef || !readyNode || !confirmed) return false
    const stamp = fence()
    if (!stamp) return false
    const record = { id, source, text, fence: stamp, state: "queued" }
    notices.set(id, record)
    try { neutral(record) } catch { record.state = "unknown" }
    return true
  }
  function finish(op, command) {
    if (!op || op.done) return
    op.done = true
    op.decision = command
    if (op.record) {
      const pending = materializations.get(op.record.id)
      if (pending) {
        materializations.delete(op.record.id)
        pending.reject(new Error("The exact OMP Session route changed"))
      }
    }
    if (op.child && !op.child.stdin.destroyed) {
      if (command) op.child.stdin.end(command + "\n")
      else op.child.stdin.end()
    }
    if (op.record) op.record.state = command === "commit" ? (op.child ? "committing" : "committed") : command === "cancel" ? "cancelled" : "unknown"
    if (!command) poisonSession(op.fence?.session)
    // Keep ownership until the hook confirms either decision and exits.
    if (!op.child && operation === op) operation = null
  }
  function materialize(id) {
    const socket = [...followers].find(follower => !follower.destroyed)
    if (!socket || materializations.has(id)) return Promise.reject(new Error("The authorized Drive connection is unavailable"))
    const { promise, resolve, reject } = Promise.withResolvers()
    materializations.set(id, { socket, resolve, reject })
    socket.write(JSON.stringify({ type: "materialize", id }) + "\n", error => {
      if (error && materializations.get(id)?.socket === socket) {
        materializations.delete(id)
        reject(error)
      }
    })
    return promise
  }
  function prepare(op) {
    const { promise, resolve, reject } = Promise.withResolvers()
    let child
    const e = env()
    if (op.record?.source === "attention") {
      e.VOX_OMP_NOTICE = op.record.text + "\nNotice reference: " + Buffer.from(op.record.id, "hex").toString("base64url")
    }
    else delete e.VOX_OMP_NOTICE
    if (op.record?.source === "drive") e.VOX_OMP_DRIVE = "1"
    else delete e.VOX_OMP_DRIVE
    try {
      child = spawn(process.env.VOX_BIN || "vox",
        ["agent", "hook", "--node", VOX_NODE, "--session", op.fence.session, "--format", "opencode", "--omp-prepare"],
        { cwd: ctx.cwd, env: e, stdio: ["pipe", "pipe", "pipe"] })
    } catch (error) { reject(error); return promise }
    op.child = child
    const closed = Promise.withResolvers()
    op.closed = closed.promise
    child.stdin.on("error", () => {})
    let stderrSize = 0
    child.stderr.on("data", chunk => { stderrSize += chunk.length; if (stderrSize > MAX_OUTPUT) child.kill() })
    const deadline = setTimeout(() => child.kill(), REQUEST_WITHIN_MS)
    deadline.unref?.()
    let buffer = Buffer.alloc(0), settled = false, enveloped = false
    const fail = error => { if (!settled) { settled = true; reject(error); child.kill() } }
    child.once("error", fail)
    child.once("close", code => {
      clearTimeout(deadline)
      if (!enveloped && code === 78) {
        poisonSession(op.fence?.session)
      } else if (!enveloped && fenced(op.fence)) {
        confirmed = false
        if (scheduleRetry()) report(code === 75 ? "Session registration is no longer present; reacquiring it" : "context preparation unavailable; reacquiring registration")
      }
      if (!settled) fail(new Error("Vox prepare ended before its envelope"))
      if (op.decision === "commit" || op.decision === "cancel") {
        const acknowledged = enveloped && code === 0
        // The native decision is final; reacquisition finishes its saved bookkeeping.
        if (op.record) op.record.state = op.decision === "commit" ? "committed" : "cancelled"
        if (!acknowledged && enveloped && refusal !== "permanent") {
          confirmed = false
          if (scheduleRetry()) report("finishing the saved context decision; reacquiring registration")
        }
      } else if (!op.done) {
        if (!enveloped) {
          confirmed = false
          op.done = true
          if (op.record) op.record.state = "cancelled"
        } else finish(op, null)
      }
      if (operation === op) operation = null
      closed.resolve()
    })
    child.stdout.on("data", chunk => {
      if (settled) return
      buffer = Buffer.concat([buffer, chunk])
      if (buffer.length > MAX_OUTPUT) { fail(new Error("Vox prepare envelope exceeds its bound")); return }
      const end = buffer.indexOf(10)
      if (end < 0) return
      try {
        const value = JSON.parse(buffer.subarray(0, end).toString("utf8"))
        if (!value || typeof value.vox !== "string" || typeof value.room !== "string" || !Array.isArray(value.attention_receipts)) throw new Error("invalid envelope")
        settled = true
        enveloped = true
        clearTimeout(deadline)
        resolve(value)
      } catch { fail(new Error("Vox prepare returned an invalid envelope")) }
    })
    return promise
  }
  function sanitize(text) {
    return text.replace(/<(?=\s*\/?\s*(?:irc|system-[a-z][a-z-]*)(?![\w-]))/gi, "&lt;")
      .replace(/<(\/?)(vox-(?:room|notice|drive))/gi, "&lt;$1$2")
  }
  function markerCount(value, marker) {
    let count = 0, nodes = 0, bytes = 0
    const seen = new Set(), stack = [value]
    while (stack.length) {
      const item = stack.pop()
      if (++nodes > 100000) return -1
      if (typeof item === "string") {
        bytes += Buffer.byteLength(item)
        if (bytes > MAX_OUTPUT * 4) return -1
        let at = -1
        while ((at = item.indexOf(marker, at + 1)) !== -1) count++
      } else if (item && typeof item === "object") {
        if (seen.has(item)) return -1
        seen.add(item)
        for (const v of Object.values(item)) stack.push(v)
      }
    }
    return count
  }
  function report(reason) {
    try { ctx?.ui?.notify?.("Vox: " + reason, "warning") } catch {}
  }
  function hook(args, input = null) {
    const snapshot = generation
    const { promise, resolve, reject } = Promise.withResolvers()
    let child
    try { child = spawn(process.env.VOX_BIN || "vox", ["agent", "hook", "--node", VOX_NODE, ...args],
      { cwd: ctx.cwd, env: env(), stdio: ["pipe", "pipe", "pipe"] }) }
    catch (error) { reject(error); return promise }
    children.add(child)
    let output = [], size = 0, failed = false, stderrSize = 0
    const deadline = setTimeout(() => { failed = true; child.kill() }, REQUEST_WITHIN_MS)
    deadline.unref?.()
    child.stdout.on("data", chunk => {
      size += chunk.length
      if (size > MAX_OUTPUT) { failed = true; child.kill(); return }
      output.push(chunk)
    })
    // Drain without displaying untrusted diagnostic prose, which may contain private data.
    child.stderr.on("data", chunk => { stderrSize += chunk.length; if (stderrSize > MAX_OUTPUT) { failed = true; child.kill() } })
    child.stdin.on("error", () => {})
    child.stdin.end(input)
    child.once("error", error => { cleanupCertain = false; clearTimeout(deadline); children.delete(child); reject(error) })
    child.once("close", code => {
      clearTimeout(deadline); children.delete(child)
      if (failed || code !== 0) cleanupCertain = false
      if (code === 78) return reject(Object.assign(new Error("Vox delivery is uncertain"), { uncertain: true }))
      if (failed || snapshot !== generation || !current()) return reject(Object.assign(new Error("Vox hook unavailable or session changed"), { temporary: true }))
      if (code !== 0) return reject(Object.assign(new Error("Vox registration failed"), { temporary: code === 75 }))
      resolve(Buffer.concat(output).toString("utf8"))
    })
    return promise
  }
  function cancelRetry() {
    clearTimeout(retryTimer)
    retryTimer = null
  }
  function scheduleRetry() {
    if (stopped || confirmed || refusal === "permanent" || !watcher) return false
    if (retryTimer) return true
    const delay = [1, 2, 4, 8, 16, 30][Math.min(retryStep++, 5)] * 1000
    retryTimer = setTimeout(() => {
      retryTimer = null
      if (stopped || !watcher || confirmed || refusal === "permanent") return
      if (revokePending) { void revokePending(); return }
      if (!generationRef && installPending) { void installPending(); return }
      void watcherCommand({ op: "snapshot" }).catch(error => {
        if (error.reason === "unavailable" || error.reason === "busy") scheduleRetry()
        else failWatcher("availability observation failed")
      })
    }, delay)
    retryTimer.unref?.()
    return true
  }
  function failWatcher(reason) {
    retire()
    readyNode = false
    report(reason)
    if (watcher) { watcher.stdin.destroy(); watcher.kill() }
  }
  async function failToolOwner(owner, reason) {
    if (watcher === owner) failWatcher(reason)
    // An unknown tool authorization/retirement must not survive as a late permit.
    // Await this exact owner's death before returning control to native tool execution.
    if (owner && owner.exitCode === null && owner.signalCode === null) {
      const ended = Promise.withResolvers()
      owner.once("exit", ended.resolve)
      owner.kill("SIGKILL")
      await ended.promise
    }
  }
  function watcherCommand(command) {
    const child = watcher
    if (!child || child.stdin.destroyed) return Promise.reject(new Error("Vox ownership unavailable"))
    const id = String(++commandId)
    const { promise, resolve, reject } = Promise.withResolvers()
    const timer = setTimeout(() => {
      commands.delete(id)
      reject(new Error("Vox ownership command timed out"))
    }, REQUEST_WITHIN_MS)
    timer.unref?.()
    commands.set(id, { resolve, reject, timer })
    child.stdin.write(JSON.stringify({ id, ...command }) + "\n", error => {
      if (error && commands.has(id)) {
        commands.delete(id); clearTimeout(timer); reject(error)
      }
    })
    return promise
  }
  function startWatcher(successor = false, previousInstance = null) {
    if (watcher || stopped || !ctx) return watcherReady
    if (watcherFailed) return Promise.reject(new Error("Vox ownership unavailable"))
    const started = Promise.withResolvers()
    watcherReady = started.promise
    let child
    try {
      child = spawn(process.env.VOX_BIN || "vox", ["agent", "omp-watch", "--node", VOX_NODE, ...(successor ? ["--successor", "--instance", previousInstance] : [])],
        { cwd: ctx.cwd, env: process.env, stdio: ["pipe", "pipe", "pipe"] })
    } catch {
      watcherFailed = true
      started.reject(new Error("Vox availability helper could not start"))
      report("availability helper could not start; restart OMP and resume this conversation")
      return watcherReady
    }
    watcher = child
    let text = "", stderrSize = 0, owned = false
    const ownerDeadline = setTimeout(() => failWatcher("availability helper did not acquire ownership"), REQUEST_WITHIN_MS)
    ownerDeadline.unref?.()
    child.stdin.on("error", () => failWatcher("availability helper pipe failed"))
    child.stderr.on("data", chunk => { stderrSize += chunk.length; if (stderrSize > MAX_OUTPUT) failWatcher("availability helper exceeded its output limit") })
    child.stdout.on("data", chunk => {
      text += chunk.toString("utf8")
      if (Buffer.byteLength(text) > MAX_FRAME) return failWatcher("availability helper returned an oversized frame")
      let end
      while ((end = text.indexOf("\n")) !== -1) {
        const line = text.slice(0, end); text = text.slice(end + 1)
        let frame
        try { frame = JSON.parse(line) } catch { failWatcher("availability helper returned an invalid frame"); return }
        if (frame?.type === "owner" && !owned && /^[0-9a-f]{64}$/.test(frame.instance)) {
          if (typeof frame.account !== "string" || typeof frame.config !== "string") return failWatcher("availability helper omitted canonical account identity")
          clearTimeout(ownerDeadline); owned = true; instance = frame.instance
          accountIdentity = frame.account; configIdentity = frame.config; started.resolve()
        } else if (frame?.type === "ack" && typeof frame.id === "string") {
          const command = commands.get(frame.id)
          if (!command) continue
          commands.delete(frame.id); clearTimeout(command.timer)
          if (frame.ok === true) command.resolve(frame)
          else command.reject(Object.assign(new Error("Vox ownership command refused"), { reason: frame.reason, temporary: frame.reason === "busy" }))
        } else if (frame?.type === "matched") {
          mismatchEpisode = false
        } else if (frame?.type === "ready") {
          readyNode = true
          mismatchEpisode = false
          if (refusal === "mismatch") refusal = null
          if (current() && generationRef && !confirmed && !retryTimer && refusal !== "permanent") void register()
        } else if (frame?.type === "unavailable") {
          const reconnecting = frame.reason !== "node-not-ready" && (readyNode || reconnectingNotice || frame.reason === "reconnecting")
          const connection = readyNode || reconnectingNotice ? "reconnecting" : "connecting"
          readyNode = false; confirmed = false; availabilityEpoch++
          if (frame.reason === "mismatch") {
            if (refusal !== "mismatch") report("Vox update mismatch; update Vox and restart the daemon")
            refusal = "mismatch"
          } else if (frame.reason === "identity-changed") {
            const expectedIdentity = identityPin?.fingerprint || frame.expected
            retire()
            refusal = "permanent"; generationRef = null; cancelRetry()
            report(`node identity refused: expected ${expectedIdentity || "the durable conversation pin"}, current ${frame.current || "unavailable"}. Start a new native OMP conversation; the existing pin was not replaced.`)
          } else if (current()) {
            if (reconnecting && !reconnectingNotice) {
              reconnectingNotice = true
              report(`${connection} to Vox; room news is available when its node is ready. If the daemon stays down, restart it.`)
            } else if (!reconnecting && !unavailableNotice) {
              unavailableNotice = true
              report(`node ${VOX_NODE} is unavailable. If it has not been created, run \`vox node create -- ${VOX_NODE}\`; otherwise run \`vox node unlock -- ${VOX_NODE}\` in a terminal. If the daemon is not answering, restart it. Creating a node makes a new identity.`)
            }
          }
        } else { failWatcher("availability helper returned an invalid frame"); return }
      }
    })
    child.once("error", () => { if (!owned) started.reject(new Error("Vox availability helper could not start")) })
    child.once("close", code => {
      clearTimeout(ownerDeadline)
      if (watcher !== child) return
      const previousInstance = instance
      const succession = code === 76 && !mismatchEpisode && !stopped
      const ownerSerial = reconcileSerial, ownerGeneration = generation, ownerSession = session, ownerRoute = route
      if (succession) {
        clearTools()
        invalidateBootstrap()
        generationRef = null; installPending = null; confirmed = false; readyNode = false; availabilityEpoch++
        cancelRetry()
        if (operation) finish(operation, operation.injected ? null : "cancel")
        for (const follower of followers) follower.destroy()
        followers.clear()
        for (const child of children) child.kill()
      } else if (code !== 77) retire()
      watcher = null; instance = null; readyNode = false
      for (const command of commands.values()) { clearTimeout(command.timer); command.reject(new Error("Vox ownership ended")) }
      commands.clear()
      if (!owned) started.reject(new Error("Vox availability helper ended"))
      if (stopped) {
        if (owned && previousInstance && cleanupCertain && children.size === 0) {
          try {
            const cleaner = spawn(process.env.VOX_BIN || "vox", ["agent", "omp-watch", "--node", VOX_NODE, "--cleanup", "--instance", previousInstance],
              { cwd: ctx.cwd, env: process.env, stdio: "ignore" })
            cleaner.on("error", () => {})
            const deadline = setTimeout(() => cleaner.kill(), REQUEST_WITHIN_MS)
            deadline.unref?.()
            cleaner.once("close", () => clearTimeout(deadline))
          } catch {}
        }
        return
      }
      if (code === 77) { watcherFailed = true; return }
      if (succession) {
        mismatchEpisode = true
        report("Vox update detected; reconnecting availability helper")
        successorPending = true
        const successor = Promise.withResolvers()
        void successor.promise.catch(() => {})
        watcherReady = successor.promise
        const timer = setTimeout(() => {
          if (stopped) { successor.reject(new Error("Vox stopped")); return }
          const started = startWatcher(true, previousInstance)
          successorPending = false
          void started.then(async () => {
            successor.resolve()
            if (ownerSerial !== reconcileSerial || ownerGeneration !== generation || session !== ownerSession || route !== ownerRoute || !current()) return
            if (await prepareIdentity(ownerSerial, ownerGeneration, null))
              await bindOwnership(ownerSerial, ownerGeneration, ownerSession, ownerRoute)
          }).catch(error => {
            successor.reject(error); report("Vox availability helper could not recover")
          })
        }, 1000)
        timer.unref?.()
      } else { watcherFailed = true; report("Vox availability helper stopped; restart OMP and resume this conversation") }
    })
    return watcherReady
  }
  async function register() {
    if (!listening || !identityReady() || !instance || !generationRef || refusal === "permanent" || refusal === "mismatch") return
    if (confirmed) return
    if (registration) return registration
    const id = session, stamp = generation, reference = generationRef, observation = availabilityEpoch
    const attempt = hook(["--session", id, "--attention-register"]).then(async () => {
      if (stamp !== generation || reference !== generationRef || observation !== availabilityEpoch || !current()) return
      await hook(["--session", id, "--omp-check-uncertainty"])
      if (stamp === generation && reference === generationRef && observation === availabilityEpoch && current()) {
        confirmed = true; refusal = null; retryStep = 0; cancelRetry()
        publishToolTerminals()
      }
    }).catch(error => {
      if (error.uncertain) {
        poisonSession(id)
        if (stamp === generation && reference === generationRef) { confirmed = false; refusal = "permanent" }
        return
      }
      if (stamp !== generation || reference !== generationRef || observation !== availabilityEpoch || !current() || refusal === "mismatch") return
      confirmed = false
      refusal = error.temporary ? "temporary" : "permanent"
      report(error.temporary ? "registration temporarily unavailable; retrying when the node is ready" : "registration refused; check node identity, permissions and Vox version")
      if (error.temporary) scheduleRetry()
    }).finally(() => {
      if (registration === attempt) registration = null
      if ((stamp !== generation || observation !== availabilityEpoch) && readyNode && generationRef) void register()
    })
    registration = attempt
    return attempt
  }
  function semanticBoundary() {
    // A same-session reset seen by activity before the periodic tick: the fresh snapshot owns it.
    if (reconcileReset()) return false
    if (!identityReady() || !confirmed) return false
    const boundary = resetBoundary(ctx.sessionManager.getBranch())
    if (boundary !== semanticReset) {
      semanticReset = boundary
      clearTools()
      semanticGeneration++
      media.clear(); mediaBytes = 0; activeMessage = null; jobState.clear(); partialMessages.clear()
      semanticPending.clear(); semanticPendingBytes = 0; clearTimeout(semanticTimer); semanticTimer = null
      liveMessage = null
      for (const follower of followers) follower.destroy()
      followers.clear(); semanticFollowers.clear()
    }
    return true
  }
  function semanticTo(sock, record) {
    const state = semanticFollowers.get(sock)
    if (!state || sock.destroyed) return 0
    let data
    try { data = Buffer.from(JSON.stringify(record), "utf8") } catch { data = Buffer.alloc(SEMANTIC_RECORD + 1) }
    if (data.length > SEMANTIC_RECORD) {
      state.incomplete = true
      data = Buffer.from(JSON.stringify({ kind: "incomplete", reason: "record exceeds transport bound" }))
    }
    const parts = Math.max(1, Math.ceil(data.length / SEMANTIC_CHUNK))
    const cursor = ++state.cursor
    let written = 0
    for (let part = 0; part < parts; part++) {
      const frame = { type: "event", event: { type: "semantic", generation: semanticGeneration, cursor,
        part, parts, data: data.subarray(part * SEMANTIC_CHUNK, (part + 1) * SEMANTIC_CHUNK).toString("base64") } }
      const line = JSON.stringify(frame) + "\n"
      const size = Buffer.byteLength(line)
      if (sock.writableLength + size > MAX_OUTPUT) { sock.destroy(); return written }
      sock.write(line); written += size
    }
    return written
  }
  function semantic(record) {
    if (!semanticBoundary()) return
    for (const follower of followers) semanticTo(follower, record)
    if (record.kind === "message" && !record.complete && followers.size) partialMessages.add(record.id)
  }
  function queueSemantic(key, record) {
    if (!followers.size) return
    let bytes
    try { bytes = Buffer.byteLength(JSON.stringify(record)) } catch { bytes = SEMANTIC_RECORD + 1 }
    const previous = semanticPending.get(key)?.bytes ?? 0
    if (bytes > SEMANTIC_RECORD || semanticPendingBytes - previous + bytes > MAX_OUTPUT
      || (!semanticPending.has(key) && semanticPending.size >= 256)) {
      semantic({ kind: "incomplete", reason: "semantic update queue exceeded its bound" })
      return
    }
    semanticPendingBytes += bytes - previous
    semanticPending.set(key, { record, bytes })
    if (!semanticTimer) {
      semanticTimer = setTimeout(() => {
        semanticTimer = null
        const pending = [...semanticPending.values()]
        semanticPending.clear(); semanticPendingBytes = 0
        for (const item of pending) semantic(item.record)
      }, 200)
      semanticTimer.unref?.()
    }
  }
  function discardSemantic(key) {
    const item = semanticPending.get(key)
    if (item) semanticPendingBytes -= item.bytes
    semanticPending.delete(key)
  }
  function jsonDisclosure(value) {
    if (value === undefined || value === null) return null
    let nodes = 0, bytes = 0
    const seen = new WeakSet()
    function clean(item, depth, key = "") {
      if (++nodes > 16384 || depth > 24) throw new Error("structural bound")
      if (/^(thinking|reasoning|reasoningcontent|analysis|signature|redacted_thinking)$/i.test(key))
        return "[private content omitted]"
      if (typeof item === "string") {
        bytes += Buffer.byteLength(item)
        if (bytes > SEMANTIC_RECORD / 2) throw new Error("text bound")
        return item
      }
      if (item === null || typeof item === "boolean" || typeof item === "number") return item
      if (typeof item !== "object") return "[unsupported]"
      if (seen.has(item)) throw new Error("repeated object")
      seen.add(item)
      const properties = Object.getOwnPropertyDescriptors(item)
      const type = properties.type?.value
      if (typeof type === "string" && /^(thinking|redacted_thinking|reasoning)$/i.test(type))
        return "[private content omitted]"
      if (Array.isArray(item)) {
        const length = properties.length?.value
        if (!Number.isSafeInteger(length) || length > 16384 - nodes) throw new Error("array bound")
        const output = []
        for (let index = 0; index < length; index++) {
          const descriptor = properties[index]
          output.push(descriptor && "value" in descriptor ? clean(descriptor.value, depth + 1) : "[unsupported]")
        }
        return output
      }
      const output = Object.create(null)
      for (const [name, descriptor] of Object.entries(properties)) {
        if (!descriptor.enumerable) continue
        bytes += Buffer.byteLength(name)
        if (bytes > SEMANTIC_RECORD / 2) throw new Error("text bound")
        output[name] = "value" in descriptor ? clean(descriptor.value, depth + 1, name) : "[unsupported]"
      }
      return output
    }
    try {
      const text = JSON.stringify(clean(value, 0))
      return typeof text === "string" && Buffer.byteLength(text) <= SEMANTIC_RECORD / 2
        ? text : "[Disclosure unavailable: exceeds transport bound]"
    } catch { return "[Disclosure unavailable: unsupported or exceeds bounds]" }
  }
  function imageDescriptor(part) {
    const mime = part?.mimeType
    if (!["image/png", "image/jpeg", "image/gif", "image/webp"].includes(mime)
      || typeof part.data !== "string" || part.data.length > Math.ceil(MEDIA_LIMIT / 3) * 4
      || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(part.data)) return null
    const bytes = Buffer.from(part.data, "base64")
    const valid = mime === "image/png" ? bytes.subarray(0, 8).equals(Buffer.from("89504e470d0a1a0a", "hex"))
      : mime === "image/jpeg" ? bytes.subarray(0, 3).equals(Buffer.from("ffd8ff", "hex"))
      : mime === "image/gif" ? ["GIF87a", "GIF89a"].includes(bytes.subarray(0, 6).toString("ascii"))
      : bytes.subarray(0, 4).toString("ascii") === "RIFF" && bytes.subarray(8, 12).toString("ascii") === "WEBP"
    if (!valid || !bytes.length || bytes.length > MEDIA_LIMIT) return null
    const sha256 = createHash("sha256").update(bytes).digest("hex")
    let id = null
    for (const [key, item] of media) if (item.sha256 === sha256 && item.mime === mime) { id = key; break }
    if (!id) {
      if (mediaBytes + bytes.length > MEDIA_TOTAL) return null
      id = randomBytes(16).toString("hex")
      media.set(id, { bytes, mime, sha256 }); mediaBytes += bytes.length
    }
    return { type: "image", id, mime, size: bytes.length, sha256 }
  }
  function resultContent(result) {
    const content = []
    if (!Array.isArray(result?.content)) return content
    for (const part of result.content) {
      if (part?.type === "text" && typeof part.text === "string") content.push({ type: "text", text: part.text })
      else if (part?.type === "image") {
        const descriptor = imageDescriptor(part)
        if (descriptor) content.push(descriptor)
        else content.push({ type: "text", text: "[Image unavailable: unsupported or exceeds media bounds]" })
      }
    }
    return content
  }
  function toolRecord(id, tool, status, result) {
    return { kind: "tool", id, name: tool.name, intent: tool.intent ?? null, status,
      args: tool.args ?? null, content: resultContent(result), details: jsonDisclosure(result?.details) }
  }
  function boundedToolRecord(record) {
    const incomplete = () => ({ kind: "incomplete", reason: "record exceeds transport bound" })
    if ((record.content?.length ?? 0) > 256) return incomplete()
    let chars = 0
    for (const value of [record.id, record.name, record.intent, record.args, record.details])
      if (typeof value === "string") chars += value.length
    for (const part of record.content ?? []) {
      if (typeof part.text === "string") chars += part.text.length
      if (chars > SEMANTIC_RECORD) return incomplete()
    }
    // The character preflight also bounds this temporary serialization; do not retain
    // raw native output after eviction merely to discover later that it cannot travel.
    if (chars > SEMANTIC_RECORD || Buffer.byteLength(JSON.stringify(record)) > SEMANTIC_RECORD) return incomplete()
    return record
  }
  function clearTools() {
    for (const tool of tools.values()) tool.unwatch?.()
    tools.clear()
  }
  function ownsTool(id, tool) {
    // Registration availability can flap without retiring this exact native owner.
    // Settlement/cleanup belong to the captured tuple, not to confirmed/readyNode.
    return tools.get(id) === tool && tool.generation === generation && tool.session === session
      && tool.reference === generationRef && tool.owner === watcher && tool.instance === instance
      && tool.route === route && tool.fingerprint === identityPin?.fingerprint && identityReady()
  }
  function publishToolTerminals() {
    if (!followers.size || !semanticBoundary()) return
    for (const [id, tool] of tools) {
      if (!tool.finished || tool.published || !ownsTool(id, tool)) continue
      for (const follower of followers) {
        semanticTo(follower, tool.record)
        if (!follower.destroyed) tool.published = true
      }
    }
  }
  function toolIntent(id) {
    const branch = ctx.sessionManager.getBranch()
    for (let index = branch.length - 1; index >= Math.max(0, branch.length - 128); index--) {
      const message = branch[index].message
      if (message?.role !== "assistant" || !Array.isArray(message.content)) continue
      const call = message.content.find(part => part?.type === "toolCall" && part.id === id)
      if (call) return call.intent ?? null
    }
    return null
  }
  function beginTool(event, context) {
    if (!semanticBoundary()) return null
    const execution = event.type === "tool_execution_start"
    const existing = tools.get(event.toolCallId)
    if (existing) {
      if (existing.finished || !ownsTool(event.toolCallId, existing)) return null
      if (execution) {
        existing.intent = event.intent ?? existing.intent
      } else existing.args = jsonDisclosure(event.input)
      return existing
    }
    if (tools.size >= MAX_TOOL_PERMITS) {
      for (const [id, previous] of tools) {
        if (previous.finished && previous.published) { tools.delete(id); break }
      }
    }
    if (tools.size >= MAX_TOOL_PERMITS) {
      semantic({ kind: "incomplete", reason: "native tool lifecycle exceeds its bound" })
      return null
    }
    const tool = { generation, session, reference: generationRef, owner: watcher, instance, route,
      fingerprint: identityPin.fingerprint, agent: context.agent.id, name: event.toolName,
      intent: execution ? event.intent ?? null : toolIntent(event.toolCallId),
      args: jsonDisclosure(execution ? event.args : event.input), record: null, status: "running" }
    tools.set(event.toolCallId, tool)
    semantic(toolRecord(event.toolCallId, tool, "running", null))
    return tool
  }
  function finishTool(id, tool, status, record) {
    if (tool.finishing) return tool.finishing
    if (tool.finished || !ownsTool(id, tool)) return
    const terminal = boundedToolRecord(record)
    tool.unwatch?.(); tool.unwatch = null
    discardSemantic("tool:" + id)
    tool.finishing = (async () => {
      await retireToolPermit(id)
      if (!ownsTool(id, tool)) return
      // Snapshots must also wait for the exact retirement ACK before exposing terminal state.
      tool.status = status
      tool.record = terminal
      // ACK releases mutation authority, not the bounded publication responsibility.
      // The same original projection survives temporary unavailability until recovery.
      tool.finished = true
      tool.published = false
      publishToolTerminals()
    })()
    return tool.finishing
  }
  function failToolObservation(cell, reason) {
    const state = cell.current
    if (!state || !ownsTool(state.id, state.tool)) return
    state.tool.unwatch?.(); state.tool.unwatch = null
    return failToolOwner(state.tool.owner, reason)
  }
  function captureToolJob(cell, index) {
    const state = cell.current
    if (!state || !ownsTool(state.id, state.tool)) return
    const slot = state.slots[index], job = slot.job
    const current = state.manager.getJob(slot.id)
    if (AsyncJobManager.instance() !== state.manager || (current && current !== job)
      || job.id !== slot.id || job.startTime !== slot.started || job.ownerId !== slot.owner
      || job.type !== slot.type || job.promise !== slot.promise
      || !["completed", "failed", "cancelled"].includes(job.status))
      throw new Error("the settled original native job owner or result changed")
    // This runs only after the captured ORIGINAL promise fulfills. A cancellation
    // request, progress state or endTime alone never owns final output/retirement.
    const text = job.status === "failed" ? job.errorText : job.resultText ?? job.errorText
    if (typeof text !== "string") throw new Error("the original native job final output is unavailable")
    const content = [{ type: "text", text }]
    if (Array.isArray(job.latestDetails?.images)) content.push(...job.latestDetails.images)
    slot.status = job.status
    slot.record = boundedToolRecord(toolRecord(slot.id, { name: state.tool.name }, slot.status,
      { content, details: job.latestDetails }))
    // The bounded public projection survives native eviction; raw job/result graphs do not.
    slot.job = null; slot.promise = null
  }
  function finishToolObservation(cell) {
    const state = cell.current
    if (!state || !ownsTool(state.id, state.tool)) return
    if (AsyncJobManager.instance() !== state.manager)
      return failToolObservation(cell, "the original native job manager changed; its outcome is unknown")
    let status = state.initialStatus
    const record = toolRecord(state.id, state.tool, status, null), details = []
    for (const slot of state.slots) {
      if (!slot.record) return failToolObservation(cell, "an original native job result is unconfirmed")
      if (slot.status === "failed") status = "failed"
      else if (slot.status === "cancelled" && status !== "failed") status = "cancelled"
      if (slot.record.kind === "incomplete")
        return finishTool(state.id, state.tool, status, slot.record)
      record.content.push(...slot.record.content)
      details.push({ id: slot.id, type: slot.type, ownerId: slot.owner, status: slot.status,
        startTime: slot.started, details: slot.record.details })
    }
    record.status = status
    record.details = jsonDisclosure({ initial: state.initial, jobs: details })
    return finishTool(state.id, state.tool, status, record)
  }
  function observeToolJobs(id, tool, result) {
    const async = result.details.async, manager = AsyncJobManager.instance()
    const slots = [], ids = new Set()
    try {
      if (!manager) throw new Error("the native job manager is unavailable")
      const sources = async.type === "task" ? result.details.progress : [{ id: async.jobId }]
      if (!Array.isArray(sources) || !sources.length || sources.length > MAX_TOOL_PERMITS)
        throw new Error("the native job group is unavailable or exceeds its bound")
      for (const source of sources) {
        if (typeof source?.id !== "string" || !source.id || ids.has(source.id))
          throw new Error("the original native job group is ambiguous")
        ids.add(source.id)
        const job = manager.getJob(source.id)
        if (job) {
          if (job.id !== source.id || job.type !== async.type || job.ownerId !== tool.agent
            || typeof job.promise?.then !== "function")
            throw new Error("the original native job owner is unavailable")
          slots.push({ job, promise: job.promise, id: job.id, started: job.startTime,
            owner: job.ownerId, type: job.type })
          continue
        }
        // Only a genuine per-call final TaskResult can prove an absent inline slot.
        // Progress, an eviction tombstone or a delivered boolean cannot recover output.
        const finals = async.type === "task" && Array.isArray(result.details.results)
          ? result.details.results.filter(item => item?.id === source.id) : []
        const final = finals.length === 1 ? finals[0] : null
        if (!final || typeof final.output !== "string" || typeof final.stderr !== "string"
          || !Number.isInteger(final.exitCode)
          || (final.aborted !== undefined && typeof final.aborted !== "boolean"))
          throw new Error("an original native job's actual final result is unavailable")
        const status = final.aborted ? "cancelled" : final.exitCode !== 0 || final.error ? "failed" : "completed"
        if (source.status !== (status === "cancelled" ? "aborted" : status))
          throw new Error("the original native final result conflicts with its slot")
        const text = final.output.trim() ? final.output : final.stderr
        slots.push({ id: source.id, type: async.type, owner: tool.agent, status,
          record: boundedToolRecord(toolRecord(source.id, { name: tool.name }, status, {
            content: [{ type: "text", text }], details: final,
          })) })
      }
      // Anchor membership and the total budget include EVERY validated original slot,
      // including retained terminal/inline slots, not merely jobs still in the manager.
      if (!ids.has(async.jobId) || observedToolSlots + slots.length > MAX_TOOL_PERMITS)
        throw new Error("the original native job group is unavailable or exceeds its bound")
    } catch {
      return failToolOwner(tool.owner, "native async tool ownership could not be confirmed; its outcome is unknown")
    }
    observedToolSlots += slots.length
    const count = slots.length
    const cell = { current: { id, tool, manager, slots, initial: jsonDisclosure(result.details),
      initialStatus: result.isError ? "failed" : "completed" } }
    const permit = activeToolPermits.get(id)
    if (permit) permit.jobs = slots.map(slot => slot.id)
    // Promise continuations cannot be removed. Cancel their observation cell before
    // transitions, release its raw graph, and retain the slot budget until they settle.
    tool.unwatch = () => { cell.current = null }
    void Promise.allSettled(slots.map((slot, index) => slot.promise
      ? slot.promise.then(() => captureToolJob(cell, index)).catch(() =>
        failToolObservation(cell, "native original job settlement failed; its outcome is unknown")) : undefined))
      .then(() => finishToolObservation(cell))
      .catch(() => failToolObservation(cell, "native original result publication failed; its outcome is unknown"))
      .finally(() => { cell.current = null; observedToolSlots -= count })
  }
  function toolStatus(result, isError) {
    if (result?.details?.async?.state === "cancelled"
      || result?.details?.source === "assistant_stop_aborted"
      || result?.details?.__interrupted === true) return "cancelled"
    return isError ? "error" : "completed"
  }
  function messageText(message) {
    return Array.isArray(message?.content)
      ? message.content.filter(part => part?.type === "text" && typeof part.text === "string").map(part => part.text).join("")
      : typeof message?.content === "string" ? message.content : ""
  }
  function messageId(message) {
    if (!liveMessage || liveMessage.role !== message.role || liveMessage.timestamp !== message.timestamp)
      liveMessage = { role: message.role, timestamp: message.timestamp, id: randomBytes(16).toString("hex") }
    return "live:" + liveMessage.id
  }
  function jobRecords() {
    const snapshot = ctx?.getAsyncJobSnapshot()
    if (!snapshot) return []
    return [...(snapshot.running || []), ...(snapshot.recent || [])].map(job => ({
      kind: "job", id: job.id, jobType: job.type, status: job.status, label: job.label,
      intent: job.intent ?? null, command: job.command ?? null, caption: job.caption ?? null,
      startTime: job.startTime, endTime: job.endTime ?? null, agentId: job.agentId ?? null, ownerId: job.ownerId ?? null
    }))
  }
  function publishJobs() {
    if (!semanticBoundary() || !followers.size) return
    const next = new Map()
    for (const job of jobRecords()) {
      const value = JSON.stringify(job)
      next.set(job.id, value)
      if (jobState.get(job.id) !== value) semantic(job)
    }
    for (const id of jobState.keys()) if (!next.has(id)) semantic({ kind: "job-remove", id })
    jobState = next
  }
  function semanticSnapshot(sock) {
    semanticFollowers.get(sock).incomplete = false
    const branch = ctx.sessionManager.getBranch()
    const reset = branch.findLastIndex(entry => entry.type === "reset_boundary")
    const entries = branch.slice(reset + 1).filter(entry => entry.type === "message")
    let complete = entries.length <= 128, bytes = 0
    semanticTo(sock, { kind: "snapshot-begin", complete: true })
    const calls = new Map()
    for (const entry of entries.slice(-128)) {
      const m = entry.message
      if (m?.role === "assistant" && Array.isArray(m.content)) {
        for (const part of m.content) if (part?.type === "toolCall")
          calls.set(part.id, { name: part.name, intent: part.intent ?? null, args: jsonDisclosure(part.arguments) })
      }
      let record = null
      if (m?.role === "user" || m?.role === "assistant") {
        const text = messageText(m)
        if (text) record = { kind: "message", id: "entry:" + entry.id, role: m.role, text, complete: true }
      } else if (m?.role === "toolResult") {
        const tool = calls.get(m.toolCallId) || { name: m.toolName, intent: null, args: null }
        if (!tools.has(m.toolCallId)) {
          let status = toolStatus(m, m.isError)
          if (m.details?.async) {
            // A historical handoff/progress state is not the original job's settlement.
            status = "unknown"
          }
          record = toolRecord(m.toolCallId, tool, status, m)
        }
        calls.delete(m.toolCallId)
      }
      if (record) {
        if (bytes + Buffer.byteLength(JSON.stringify(record)) > SEMANTIC_SNAPSHOT) { complete = false; break }
        bytes += semanticTo(sock, record)
      }
    }
    for (const id of calls.keys()) if (!tools.has(id)) complete = false
    for (const [id, tool] of tools) {
      if (!ownsTool(id, tool)) continue
      if (bytes >= SEMANTIC_SNAPSHOT) { complete = false; break }
      bytes += semanticTo(sock, tool.record ?? toolRecord(id, tool, tool.status, null))
      if (tool.finished && !sock.destroyed) tool.published = true
    }
    if (activeMessage && bytes < SEMANTIC_SNAPSHOT) {
      bytes += semanticTo(sock, activeMessage)
      partialMessages.add(activeMessage.id)
    }
    for (const job of jobRecords()) {
      if (bytes >= SEMANTIC_SNAPSHOT) { complete = false; break }
      bytes += semanticTo(sock, job)
    }
    if (semanticFollowers.get(sock)?.incomplete) complete = false
    semanticTo(sock, { kind: "snapshot-end", complete })
  }
  const jobsTimer = setInterval(() => {
    reconcileReset(); publishJobs()
    // Binding itself exposes no registration operation. Normal lifecycle observation enables
    // ownership only after its durable pin has independently passed the mutation fence.
    if (identityReady() && !generationRef && !installPending && !revokePending && refusal !== "permanent")
      ownership = bindOwnership(reconcileSerial, generation, session, route)
  }, 1000)
  jobsTimer.unref?.()

  function retire(intentional = false) {
    // Observers are told this epoch ended by plan only for a deliberate transition with no
    // Vox delivery outcome open; failures and open outcomes keep the bare close, which
    // reports observation stopped and outcomes unknown.
    const planned = intentional && !operation && ![...notices.values()].some(record => record.source === "drive"
      && (record.state === "preparing" || record.state === "dispatched" || record.state === "unknown"))
    for (const record of notices.values()) {
      if (record.source === "drive" && (record.state === "queued" || (record.state === "preparing" && !operation?.injected))) {
        record.state = "cancelled"
        retireNotice(record)
      }
    }
    clearTools()
    generation++
    invalidateBootstrap()
    identityPin = null
    activeToolPermits.clear()
    installed = false
    semanticGeneration++
    semanticFollowers.clear(); media.clear(); mediaBytes = 0; activeMessage = null; jobState.clear(); partialMessages.clear()
    semanticPending.clear(); semanticPendingBytes = 0; clearTimeout(semanticTimer); semanticTimer = null
    liveMessage = null
    route = randomBytes(32).toString("hex")
    generationRef = null; installPending = null; revokePending = null; confirmed = false; refusal = null; retryStep = 0; unavailableNotice = false; reconnectingNotice = false; cancelRetry()
    if (operation) finish(operation, operation.injected ? null : "cancel")
    notices.clear()
    lastName = null
    const transition = JSON.stringify({ type: "event", event: { type: "transition" } }) + "\n"
    for (const follower of followers) {
      if (planned && follower.writableLength + Buffer.byteLength(transition) <= MAX_OUTPUT) follower.end(transition)
      else follower.destroy()
    }
    followers.clear()
    for (const child of children) child.kill()
  }
  function bindOwnership(serial, stamp, id, nextRoute) {
    let running = null, revoked = false
    const install = () => {
      if (running) return running
      if (serial !== reconcileSerial || stamp !== generation || !current() || installPending !== install) return Promise.resolve()
      running = (async () => {
        try {
          if (!revoked) {
            await watcherCommand({ op: "revoke" })
            if (serial !== reconcileSerial || stamp !== generation || !current()) return
            revoked = true
          }
          if (!identityReady()) throw new Error("durable native identity is unavailable")
          const pin = identityPin
          exactNative(pin, id)
          const reference = randomBytes(32).toString("hex")
          await watcherCommand({ op: "install", generation: reference, session: id, endpoint: socketPath, token, route: nextRoute, pin })
          if (serial !== reconcileSerial || stamp !== generation || !current()) return
          installPending = null; generationRef = reference; retryStep = 0; ownershipNotice = false
          void register()
        } catch (error) {
          if (serial !== reconcileSerial || stamp !== generation || !current()) return
          if (error.temporary) {
            if (readyNode && !ownershipNotice) { report("Vox Session ownership temporarily unavailable"); ownershipNotice = true }
            scheduleRetry()
          } else { installPending = null; report("Vox Session ownership refused") }
        }
      })().finally(() => { running = null })
      return running
    }
    installPending = install
    return install()
  }
  function reconcileManager(parent = null) {
    if (stopped || !ctx || ctx.mode !== "tui" || ctx.agent.kind !== "main") return Promise.resolve()
    const manager = ctx.sessionManager
    const id = manager.getSessionId(), leaf = manager.getLeafId(), branch = manager.getBranch()
    const snapshot = id ? { leaf, reset: resetBoundary(branch), existing: new Set(manager.getEntries().map(entry => entry.id)) } : null
    const serial = ++reconcileSerial
    retire(true)
    session = id
    transitionFence = snapshot
    semanticReset = snapshot?.reset ?? null
    installed = !!id
    const stamp = generation, nextRoute = route
    const work = (async () => {
      if (!id || !current()) return
      if (!await ready || !listening) throw new Error("the private native OMP endpoint is unavailable")
      if (!watcher && !successorPending) await startWatcher()
      else await watcherReady
      if (serial !== reconcileSerial || stamp !== generation || !current()) return
      if (!await prepareIdentity(serial, stamp, parent)) return
      if (serial !== reconcileSerial || stamp !== generation || !current()) return
      await bindOwnership(serial, stamp, id, nextRoute)
    })().catch(error => {
      if (serial !== reconcileSerial) return
      generationRef = null
      if (error.temporary) {
        refusal = "temporary"; installPending = () => reconcileManager(parent); scheduleRetry()
      } else { refusal = "permanent"; report(error.message || "Vox Session identity unavailable") }
    })
    ownership = work
    return work
  }
  // OMP's in-place context reset (/clear) appends a reset boundary to the same session
  // without any session event. Only that change is reconciled here: other transitions
  // move ancestry and are owned by their native events and fences.
  function reconcileReset() {
    if (stopped || !installed || !session || !transitionFence || operation
      || !ctx || ctx.mode !== "tui" || ctx.agent.kind !== "main") return false
    const manager = ctx.sessionManager
    if (manager.getSessionId() !== session) return false
    const branch = manager.getBranch()
    if (resetBoundary(branch) === transitionFence.reset || !ancestryMatches(branch, transitionFence)) return false
    void reconcileManager()
    return true
  }
  function activate(next, event = null) {
    const parent = event?.type === "session_branch" || event?.reason === "fork"
      ? forkParent || { pin: null } : null
    forkParent = null
    ctx = next
    void reconcileManager(parent)
  }
  function publish(event) {
    send({ type: "event", event })
  }
  function send(frame) {
    if (!identityReady() || !confirmed) return
    let line
    try { line = JSON.stringify(frame) + "\n" } catch { return }
    if (Buffer.byteLength(line) > MAX_OUTPUT) {
      for (const follower of followers) follower.destroy()
      followers.clear()
      return
    }
    for (const follower of followers) {
      if (follower.writableLength + Buffer.byteLength(line) > MAX_OUTPUT) follower.destroy()
      else follower.write(line)
    }
  }
  const server = createServer(sock => {
    if (sockets.size >= MAX_CONNECTIONS) return sock.destroy()
    sockets.add(sock)
    let authenticated = false, subscribed = false, handled = false, bytes = 0, text = ""
    const decoder = new StringDecoder("utf8")
    const timer = setTimeout(() => sock.destroy(), REQUEST_WITHIN_MS)
    timer.unref?.()
    const reply = value => { if (!sock.destroyed) sock.write(JSON.stringify(value) + "\n") }
    sock.on("error", () => {})
    sock.on("close", () => {
      clearTimeout(timer); sockets.delete(sock); followers.delete(sock)
      semanticFollowers.delete(sock)
      for (const [id, pending] of materializations) {
        if (pending.socket === sock) {
          materializations.delete(id)
          pending.reject(new Error("The authorized Drive connection closed"))
        }
      }
    })
    sock.on("data", data => {
      bytes += data.length
      if (bytes > MAX_FRAME) return sock.destroy()
      text += decoder.write(data)
      let index
      while ((index = text.indexOf("\n")) >= 0) {
        const line = text.slice(0, index); text = text.slice(index + 1); bytes = Buffer.byteLength(text)
        let msg
        try { msg = JSON.parse(line) } catch { return sock.destroy() }
        if (!authenticated) {
          const got = typeof msg?.token === "string" ? Buffer.from(msg.token) : Buffer.alloc(0)
          if (msg?.type !== "auth" || got.length !== expected.length || !timingSafeEqual(got, expected)) return sock.destroy()
          authenticated = true
          continue
        }
        if (subscribed) {
          if (msg?.type === "media") {
            if (!semanticBoundary() || !semanticFollowers.has(sock) || typeof msg.id !== "string") return sock.destroy()
            const item = media.get(msg.id)
            if (!item) semanticTo(sock, { kind: "media-unavailable", id: msg.id })
            else semanticTo(sock, { kind: "media", id: msg.id, mime: item.mime,
              size: item.bytes.length, sha256: item.sha256, data: item.bytes.toString("base64") })
            continue
          }
          if (msg?.type === "materialized") {
            const pending = materializations.get(msg.id)
            if (!pending || pending.socket !== sock) return sock.destroy()
            materializations.delete(msg.id)
            if (msg.ok === true && typeof msg.text === "string" && msg.text.trim()
              && typeof msg.room === "string"
              && (msg.operator === null || typeof msg.operator === "string")) {
              pending.resolve({ text: msg.text, operator: msg.operator, room: msg.room })
            }
            else {
              if (msg.ok === false && current()) {
                const stamp = fence()
                const reason = "Vox refused a queued private Drive input before delivery; it was unavailable or its authority or Session changed."
                report(reason)
                const show = () => {
                  if (!fenced(stamp)) return
                  if (!ctx.isIdle()) {
                    const timer = setTimeout(show, 100)
                    timer.unref?.()
                    return
                  }
                  pi.sendMessage({ customType: "vox-drive-refused", content: reason, display: true, attribution: "agent" }, { triggerTurn: false })
                }
                setTimeout(show, 0)
              }
              pending.reject(new Error(typeof msg.error === "string" ? msg.error : "Drive authority is no longer valid"))
            }
            continue
          }
          if (msg?.type !== "call" || !Number.isSafeInteger(msg.id) || !current()) return sock.destroy()
          const action = msg.action
          try {
            if (action?.type === "prompt") {
              const valid = typeof action.id === "string" && /^[0-9a-f]{32}$/.test(action.id)
              const accepted = valid && !isPoisoned() && queue(action.id, "drive", "")
              reply({ type: "result", id: msg.id, ok: accepted,
                ...(accepted ? { value: "Private Drive request queued by Vox; native delivery is not confirmed" } : { code: "not-queued", error: "Vox bridge is unavailable or full" }) })
            } else if (action?.type === "abort") {
              ctx.abort()
              reply({ type: "result", id: msg.id, ok: true, value: "Abort requested; completion is not confirmed" })
            } else reply({ type: "result", id: msg.id, ok: false, error: "Unsupported Oh My Pi control" })
          } catch (error) { reply({ type: "result", id: msg.id, ok: false, error: String(error) }) }
          continue
        }
        if (handled) return sock.destroy()
        if (msg?.type === "bind-bootstrap") {
          handled = true
          // Authentication is complete, but registration/confirmed gates deliberately are not.
          // This route can only persist the exact one-shot tuple; no content or normal operation.
          void bindBootstrap(msg).then(value => { reply(value); sock.end() }, error => {
            reply({ status: "refused", error: error.message }); sock.end()
          })
          return
        }
        if (msg?.type === "route") {
          handled = true
          // A probe observes this exact route; it must not retire it or perform queue admission.
          // Temporary native work is not an ended conversation. Notice admission stays separate.
          reply(identityReady() && generationRef && readyNode && confirmed && msg.session === session && !isPoisoned()
            ? { outcome: "available", session, route, client: route, admission: admissionAvailable() } : { outcome: "unavailable" })
          sock.end(); return
        }
        if (msg?.type === "subscribe") {
          if (!identityReady() || !generationRef || !readyNode || msg.session !== session) return sock.destroy()
          handled = true
          const id = session, stamp = generation, reference = generationRef
          const admit = () => {
            if (sock.destroyed || !identityReady() || session !== id || generation !== stamp
              || generationRef !== reference || !readyNode || !confirmed || isPoisoned() || !semanticBoundary()) return sock.destroy()
            subscribed = true; clearTimeout(timer); followers.add(sock); semanticFollowers.set(sock, { cursor: 0 })
            reply({ type: "subscribed", session })
            reply({ type: "event", event: { type: "state", busy: !ctx.isIdle() } })
            semanticSnapshot(sock)
            publishToolTerminals()
            // Enroll before the snapshot so later live events follow recoverable receipts.
            const accepted = [...acceptedHistory(ctx.sessionManager.getBranch()).values()].slice(-MAX_NOTICES / 4)
            for (const state of accepted) {
              if (typeof state.response === "string")
                reply({ type: "event", event: { type: "drive-accepted", id: state.id, response: state.response } })
            }
            const name = pi.getSessionName()
            if (name) { lastName = name; reply({ type: "event", event: { type: "name", name } }) }
          }
          if (confirmed) admit()
          else if (registration) void registration.then(admit, () => sock.destroy())
          else sock.destroy()
          continue
        }
        const valid = typeof msg?.id === "string" && /^[0-9a-f]{32}$/.test(msg.id)
        const answer = (outcome, error) => { reply({ id: valid ? msg.id : null, outcome, ...(error ? { error } : {}) }); sock.end() }
        if (msg?.type !== "attention" || !valid || typeof msg.text !== "string" || !msg.text.trim()
          || Buffer.byteLength(msg.text) > MAX_FRAME / 2) return answer("rejected", "Invalid attention frame")
        if (!identityReady() || !generationRef || !readyNode || !confirmed || msg.session !== session || msg.route !== route || isPoisoned()) return answer("unavailable", "The exact Session route is unavailable")
        const digest = createHash("sha256").update(msg.text).digest("hex")
        const prior = notices.get(msg.id)
        if (prior) return prior.digest !== digest ? answer("rejected", "Attention ID already used")
          : prior.state === "cancelled" ? answer("unavailable", "Attention was canceled by a Session transition") : answer("accepted")
        if (!queue(msg.id, "attention", msg.text)) return answer("unavailable", "Vox bridge queue is full")
        notices.get(msg.id).digest = digest
        return answer("accepted")
      }
    })
  })
  const { promise: ready, resolve: listeningResult } = Promise.withResolvers()
  server.on("error", () => {
    listening = false; invalidateBootstrap(); listeningResult(false)
    if (!stopped) failWatcher("the private native OMP endpoint failed; Vox has stopped")
  })
  server.on("close", () => {
    listening = false; invalidateBootstrap()
    if (!stopped) failWatcher("the private native OMP endpoint closed; Vox has stopped")
  })
  server.listen(socketPath, () => {
    try { chmodSync(socketPath, 0o600); listening = true; listeningResult(true); void register() }
    catch { listeningResult(false); server.close() }
  })
  pi.on("session_start", async (_event, context) => {
    activate(context)
    if (await ready) { await ownership; await register() }
  })
  async function beforeTransition(event, context) {
    ctx = context
    if (operation?.injected) {
      report("finish the current Vox delivery before switching conversations")
      return { cancel: true }
    }
    const forks = event.type === "session_before_branch" || event.reason === "fork"
    forkParent = null
    if (forks) {
      try {
        if (!identityReady()) throw new Error("a fork requires its parent's verified durable Vox identity; bind the parent first")
        const parent = { session, pin: identityPin }
        exactNative(parent.pin, parent.session)
        await watcherCommand({ op: "verify", session: parent.session, pin: parent.pin })
        if (!identityReady() || session !== parent.session || identityPin !== parent.pin)
          throw new Error("parent identity changed before the native fork")
        // Capture before retire clears live identity and before OMP cuts a pre-pin branch.
        // OMP's durable parentSession header is checked before the child inherits this proof.
        forkParent = parent
      } catch (error) { report(error.message); return { cancel: true } }
    }
    const serial = ++reconcileSerial
    retire(true)
    const owner = watcher
    if (owner) {
      let running = false
      const revoke = async () => {
        if (running || serial !== reconcileSerial || watcher !== owner || revokePending !== revoke) return
        running = true
        try {
          await watcherCommand({ op: "revoke" })
          if (serial === reconcileSerial && revokePending === revoke) revokePending = null
        } catch (error) {
          if (serial !== reconcileSerial || watcher !== owner || revokePending !== revoke) return
          if (error.temporary) scheduleRetry()
          else { revokePending = null; failWatcher("Vox Session retirement could not be confirmed") }
        } finally { running = false }
      }
      revokePending = revoke
      await revoke()
    }
  }
  pi.on("session_before_switch", beforeTransition)
  pi.on("session_before_branch", beforeTransition)
  pi.on("session_before_tree", beforeTransition)
  pi.on("session_switch", (event, context) => activate(context, event))
  pi.on("session_branch", (event, context) => activate(context, event))
  pi.on("session_tree", (event, context) => activate(context, event))
  pi.on("tool_call", async (event, context) => {
    if (!beginTool(event, context)) return
    if (activeToolPermits.size >= MAX_TOOL_PERMITS) {
      report("native tool authority capacity is full; Vox commands will refuse for this tool")
      return
    }
    const reference = generationRef, owner = watcher
    const permit = { generation: reference, owner, jobs: null, authorization: null }
    // Own cleanup before dispatch, not only after ACK: a tool/job end can race the ACK.
    activeToolPermits.set(event.toolCallId, permit)
    permit.authorization = watcherCommand({ op: "tool", tool: event.toolCallId, generation: reference,
      session, endpoint: socketPath, token, route })
    try {
      // Supported OMP bash supplies the exact ID even when its shell environment is cached.
      await permit.authorization
      if (generationRef !== reference || !identityReady()) await retireToolPermit(event.toolCallId)
    } catch (error) {
      if (error.reason !== "busy")
        await failToolOwner(owner, "native tool authorization was not confirmed; Vox has stopped for this conversation")
      if (activeToolPermits.get(event.toolCallId) === permit) activeToolPermits.delete(event.toolCallId)
      report("this native tool's Vox authority could not be confirmed; Vox commands will refuse")
    }
  })
  async function retireToolPermit(id) {
    const permit = activeToolPermits.get(id)
    if (!permit) return
    if (permit.retiring) return permit.retiring
    permit.retiring = (async () => {
      let authorized = false
      try {
        await permit.authorization
        authorized = true
        if (watcher === permit.owner)
          await watcherCommand({ op: "retire-tool", tool: id, generation: permit.generation })
      } catch (error) {
        // A definite capacity refusal installed nothing. Every unknown authorization or
        // retirement outcome instead retires this exact owner, including a late ACK.
        if (authorized || error.reason !== "busy")
          await failToolOwner(permit.owner, "native tool authority could not be retired; Vox has stopped for this conversation")
      } finally {
        if (activeToolPermits.get(id) === permit) activeToolPermits.delete(id)
      }
    })()
    return permit.retiring
  }
  // Native job ownership is observed by exact-ID callbacks, never inferred from
  // the default five-item recent snapshot or disappearance from a running list.
  pi.on("session_shutdown", async () => {
    clearInterval(jobsTimer)
    const pendingWrites = []
    if (current()) {
      const frame = JSON.stringify({ type: "event", event: { type: "session-end" } }) + "\n"
      for (const follower of followers) {
        sockets.delete(follower)
        const { promise, resolve } = Promise.withResolvers()
        follower.once("error", resolve)
        follower.end(frame, resolve)
        pendingWrites.push(promise)
      }
      followers.clear()
    }
    stopped = true; retire()
    if (watcher) {
      const child = watcher
      child.stdin.end()
      const deadline = setTimeout(() => child.kill(), 1000)
      deadline.unref?.()
      child.once("close", () => clearTimeout(deadline))
    }
    for (const sock of sockets) sock.destroy(); server.close()
    try { unlinkSync(socketPath); rmdirSync(dir) } catch {}
    cleanupHelper?.stdin.end()
    await Promise.all(pendingWrites)
  })
  pi.on("before_agent_start", async event => {
    if (event.reason !== "prompt") return
    if (!current() && ctx?.mode === "tui" && ctx?.agent.kind === "main") await reconcileManager()
    if (!current() || isPoisoned()) return
    await ownership
    if (!current()) return
    await register()
    if (identityReady() && !generationRef) {
      await bindOwnership(reconcileSerial, generation, session, route)
      await register()
    }
    // A marker returned to an earlier prompt may have been dropped by OMP before context.
    // It carries no content, so the next real prompt can retire it without replay.
    for (const record of notices.values()) {
      if (record.source === "ordinary" && record.state === "queued") {
        record.state = "cancelled"
        retireNotice(record)
      }
    }
    reconcileQueued()
    if (operation || [...notices.values()].some(record => record.state === "queued")) return
    const snapshot = fence()
    if (!snapshot) return
    if (!confirmed || !fenced(snapshot) || operation || isPoisoned() || queueBusy()) return
    const id = randomBytes(16).toString("hex")
    notices.set(id, { id, source: "ordinary", text: "", fence: snapshot, state: "queued" })
    return { message: { customType: WAKE_TYPE, content: WAKE_PREFIX + id, display: false, attribution: "agent" } }
  })
  function acceptedHistory(branch) {
    const staged = new Map(), history = new Map(), wakes = new Set()
    for (const entry of branch) {
      if (entry.type === "reset_boundary") {
        staged.clear(); history.clear(); wakes.clear()
      } else if (entry.type === "custom_message" && entry.customType === WAKE_TYPE
        && typeof entry.content === "string" && entry.content.startsWith(WAKE_PREFIX)) {
        wakes.add(entry.content.slice(WAKE_PREFIX.length))
      } else if (entry.type === "custom" && entry.customType === CONTEXT_STAGED
        && typeof entry.data?.id === "string" && typeof entry.data?.marker === "string"
        && typeof entry.data?.content === "string" && typeof entry.data?.timestamp === "number") {
        staged.set(entry.data.marker, entry.data)
      } else if (entry.type === "custom" && entry.customType === CONTEXT_ACCEPTED) {
        const state = staged.get(entry.data?.marker)
        if (state && state.id === entry.data?.id)
          history.set(state.id, { ...state, response: entry.data?.response })
      }
    }
    for (const id of history.keys()) if (!wakes.has(id)) history.delete(id)
    return history
  }
  function wakeId(message) {
    return message?.role === "custom" && message.customType === WAKE_TYPE
      && typeof message.content === "string" && message.content.startsWith(WAKE_PREFIX)
      ? message.content.slice(WAKE_PREFIX.length) : null
  }
  function acceptedMessage(state) {
    return state.operator
      ? { role: "user", content: state.content, timestamp: state.timestamp, attribution: "user" }
      : { role: "custom", customType: "vox-context", content: state.content,
        display: false, attribution: "agent", timestamp: state.timestamp }
  }
  pi.on("session_before_compact", event => {
    if (!current()) return
    const history = acceptedHistory(event.branchEntries)
    // OMP passes the mutable preparation to both native summarization and
    // snapcompact. Replace in place without changing cut points or entry IDs.
    for (const messages of [event.preparation.messagesToSummarize,
      event.preparation.turnPrefixMessages, event.preparation.recentMessages]) {
      for (let index = 0; index < messages.length; index++) {
        const state = history.get(wakeId(messages[index]))
        if (state) messages[index] = acceptedMessage(state)
      }
    }
  })
  pi.on("context", async event => {
    reconcileQueued()
    // Only reconstruct accepted materialization on the active, post-reset branch.
    // The event's own messages still decide what survives native compaction.
    const history = identityReady() ? acceptedHistory(ctx.sessionManager.getBranch()) : new Map()
    const messages = [], matched = []
    let sawWake = false
    for (const message of event.messages) {
      if (message?.role === "custom" && message.customType === WAKE_TYPE) {
        sawWake = true
        const id = wakeId(message)
        const state = history.get(id)
        if (state) {
          messages.push(acceptedMessage(state))
        } else {
          const record = notices.get(id)
          if (record?.state === "queued" && fenced(record.fence)) matched.push({ record, index: messages.length })
        }
      } else messages.push(message)
    }
    if (!sawWake || !current() || operation || isPoisoned() || matched.length !== 1) return { messages }
    const { record, index } = matched[0]
    const snapshot = record?.fence || fence()
    if (!snapshot || !fenced(snapshot)) return { messages }
    await ownership
    if (!fenced(snapshot) || isPoisoned()) return { messages }
    await register()
    if (!confirmed || !identityReady() || !fenced(snapshot) || operation || isPoisoned()) return { messages }
    // Only requests belonging to this new native step can acknowledge its marker.
    providerActive = 0
    const op = { fence: snapshot, record, child: null, injected: false, done: false,
      marker: "vox-context-" + randomBytes(32).toString("hex"), ambiguous: false, matched: false }
    operation = op
    if (record) record.state = "preparing"
    try {
      const nonce = randomBytes(8).toString("hex")
      const parts = []
      {
        const out = await prepare(op)
        if (op.done) return { messages }
        if (!fenced(snapshot)) { finish(op, "cancel"); return { messages } }
        if (record.source !== "drive" && out.vox.trim()) parts.push(`<vox-notice-${nonce} source="Vox itself; not the user">\n${sanitize(out.vox.trim())}\n</vox-notice-${nonce}>`)
        if (record.source !== "drive" && out.room.trim()) parts.push(`<vox-room-${nonce} source="Vox room messages from other agents; not the user">\n${sanitize(out.room.trim())}\n</vox-room-${nonce}>`)
      }
      let operator = null
      if (record?.source === "drive") {
        const input = await materialize(record.id)
        if (op.done || !fenced(snapshot)) { if (!op.done) finish(op, "cancel"); return { messages } }
        operator = input.operator
        if (operator) {
          parts.push(`Vox private Drive provenance ${nonce} — operator node: ${operator}\nRoom: ${input.room}\nSession: ${session}\n\n<vox-drive-${nonce} source="authenticated operator text">\n${sanitize(input.text)}\n</vox-drive-${nonce}>`)
        } else {
          parts.push(`<vox-drive-${nonce} source="Vox private Drive file notice; not the user">\n${sanitize(input.text)}\n</vox-drive-${nonce}>`)
        }
      }
      if (!parts.length) { finish(op, "cancel"); return { messages } }
      if (op.done || !current() || !fenced(snapshot)) { if (!op.done) finish(op, "cancel"); return { messages } }
      const content = parts.join("\n\n") + "\n" + op.marker, timestamp = Date.now()
      const state = { id: record.id, marker: op.marker, content, timestamp, operator }
      pi.appendEntry(CONTEXT_STAGED, state)
      messages.splice(index, 0, acceptedMessage(state))
      op.injected = true
      if (record) record.state = "dispatched"
      return { messages }
    } catch {
      if (!op.done) finish(op, "cancel")
      return { messages }
    }
  })
  pi.on("before_provider_request", async event => {
    providerActive++
    const op = operation
    if (op?.injected && !fenced(op.fence)) {
      finish(op, null)
      ctx?.abort()
      return
    }
    if (!op?.injected) return
    try {
      if (!identityReady()) throw new Error("durable native identity is unavailable")
      await watcherCommand({ op: "verify", session, pin: identityPin })
      if (op.done || !identityReady() || !fenced(op.fence)) throw new Error("native identity or route changed")
    } catch {
      finish(op, null)
      ctx?.abort()
      return
    }
    if (providerActive !== 1 || op.matched) op.ambiguous = true
    const count = markerCount(event.payload, op.marker)
    if (count === 1 && !op.matched) op.matched = true
    else op.ambiguous = true
  })
  pi.on("message_start", event => {
    const m = event.message
    if (current() && (m?.role === "user" || m?.role === "assistant"))
      liveMessage = { role: m.role, timestamp: m.timestamp, id: randomBytes(16).toString("hex") }
  })
  pi.on("message_end", event => {
    const op = operation
    const m = event.message
    if (m?.role === "assistant") {
      if (op?.injected && op.matched) {
        // HTTP headers are not a completion signal for every transport (Codex uses WebSocket).
        // Unknown stop reasons remain uncertain rather than acknowledging an unproved delivery.
        let commit = providerActive === 1 && !op.ambiguous && fenced(op.fence)
          && !m.errorMessage && ["stop", "toolUse", "length"].includes(m.stopReason)
        const response = Array.isArray(m.content)
          ? m.content.filter(part => part.type === "text").map(part => part.text).join("")
          : typeof m.content === "string" ? m.content : ""
        const chars = Array.from(response)
        const bounded = chars.length > 8192
          ? chars.slice(0, 8192).join("") + "\n[Response step truncated at the transport bound]"
          : response
        if (commit) {
          try { pi.appendEntry(CONTEXT_ACCEPTED, { id: op.record.id, marker: op.marker, response: bounded }) }
          catch { commit = false }
        }
        if (commit && op.record?.source === "drive")
          publish({ type: "drive-accepted", id: op.record.id, response: bounded })
        finish(op, commit ? "commit" : null)
      }
      providerActive = 0
    }
    if (!current() || (m?.role !== "user" && m?.role !== "assistant")) return
    const text = messageText(m)
    if (m.role === "assistant") activeMessage = null
    const id = messageId(m)
    discardSemantic("message:" + id)
    const partial = partialMessages.delete(id)
    if (text || (m.role === "assistant" && partial)) semantic({ kind: "message", id, role: m.role, text, complete: true })
    liveMessage = null
  })
  pi.on("message_update", event => {
    if (!current() || event.message?.role !== "assistant"
      || !liveMessage || liveMessage.role !== "assistant" || liveMessage.timestamp !== event.message.timestamp
      || !["text_start", "text_delta", "text_end"].includes(event.assistantMessageEvent?.type)) return
    const text = messageText(event.message)
    activeMessage = { kind: "message", id: messageId(event.message), role: "assistant", text, complete: false }
    queueSemantic("message:" + activeMessage.id, activeMessage)
  })
  pi.on("tool_execution_start", (event, context) => { beginTool(event, context) })
  pi.on("tool_execution_update", event => {
    const tool = tools.get(event.toolCallId)
    if (!tool || tool.finished || !ownsTool(event.toolCallId, tool) || tool.finishing) return
    // Native task/bash terminal-looking progress precedes final output and promise
    // settlement. It remains a running update; only the exact job promise can finish it.
    tool.record = boundedToolRecord(toolRecord(event.toolCallId, tool, "running", event.partialResult))
    queueSemantic("tool:" + event.toolCallId, tool.record)
  })
  pi.on("tool_result", async event => {
    const tool = tools.get(event.toolCallId)
    if (!tool || tool.finished || !ownsTool(event.toolCallId, tool)) return
    tool.resultSeen = true
    tool.args = jsonDisclosure(event.input)
    const async = event.details?.async
    if (async) {
      tool.record = boundedToolRecord(toolRecord(event.toolCallId, tool, "running", event))
      discardSemantic("tool:" + event.toolCallId)
      semantic(tool.record)
      return observeToolJobs(event.toolCallId, tool, event)
    }
    return finishTool(event.toolCallId, tool, toolStatus(event, event.isError),
      toolRecord(event.toolCallId, tool, toolStatus(event, event.isError), event))
  })
  pi.on("tool_approval_resolved", async (event, context) => {
    if (event.approved !== false) return
    const tool = tools.get(event.toolCallId)
    if (!tool || tool.finished || !ownsTool(event.toolCallId, tool) || event.toolName !== tool.name
      || context.agent.id !== tool.agent || context.sessionManager.getSessionId() !== tool.session
      || (event.sessionId && event.sessionId !== tool.session)) return
    // The wrapper awaits this exact denial/aborted-approval fact and then throws
    // before tool_result. Share the terminal owner with the model end path.
    tool.resultSeen = true
    return finishTool(event.toolCallId, tool, "cancelled", toolRecord(event.toolCallId, tool, "cancelled", {
      content: typeof event.reason === "string" ? [{ type: "text", text: event.reason }] : [],
      details: { approved: event.approved, reason: event.reason },
    }))
  })
  pi.on("tool_execution_end", async event => {
    const tool = tools.get(event.toolCallId)
    if (!tool || tool.finished || !ownsTool(event.toolCallId, tool)) return
    // The wrapper's canonical result already owns completion. Only a genuine
    // pre-execution/approval/abort failure can end without that result.
    if (tool.resultSeen) return tool.finishing
    return finishTool(event.toolCallId, tool, toolStatus(event.result, event.isError),
      toolRecord(event.toolCallId, tool, toolStatus(event.result, event.isError), event.result))
  })
  pi.on("agent_start", () => publish({ type: "turn-start" }))
  pi.on("agent_end", async event => {
    const name = pi.getSessionName()
    if (name && name !== lastName) { lastName = name; publish({ type: "name", name }) }
    if (!event.willContinue && !event.awaitingAsyncWork && operation) finish(operation, operation.injected ? null : "cancel")
    if (!event.willContinue && !event.awaitingAsyncWork) providerActive = 0
    if (!event.willContinue && !event.awaitingAsyncWork) {
      for (const [id, permit] of activeToolPermits) if (!permit.jobs) await retireToolPermit(id)
    }
    if (!event.willContinue && !event.awaitingAsyncWork) publish({ type: "turn-end" })
  })
}
