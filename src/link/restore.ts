// The link's part of restoring a backup on a new machine (spec 7.3, steps 4 and 5; 10.3 "Checking devices").
import { type BackupArchive, BackupError, EXT_KEY, type NodeExt } from '../backup.ts';
import type { RecoveryKeys } from '../identity.ts';
import type { Owner } from '../owner.ts';
import { verifyNodeCert } from '../wire/pairing.ts';
import type { NodeCert } from '../wire/types.ts';
import { Link } from './link.ts';

/**
 * The certificate inside a backup, if the identity signed it. A backup whose
 * certificate fails this was not written by a node of this identity, whatever
 * key it was encrypted under.
 */
export function certificateOf(archive: BackupArchive, identityPk: string): NodeCert | undefined {
  const cert: unknown = archive.node_cert;
  return verifyNodeCert(cert) && cert.identity_pk === identityPk ? cert : undefined;
}

export interface LinkRestore {
  cert_seq: number;
  relay: string;
  /** Devices that were sent the new certificate and get a snapshot next. */
  reconnected: number;
  /** Devices that were sent the new certificate and `unpaired`. */
  unpaired: number;
  /** Results put back for devices that resend a message the old node answered. */
  answered: number;
}

/**
 * After the archive is in the store: the new node takes over from the node
 * that wrote the backup. It generates its own keys and inbox, issues a
 * certificate whose seq is above every seq the identity signed (`previousSeq`
 * is the highest in the backup folder), and queues that certificate for every
 * device in the store. Devices trust the identity key, so nothing has to be
 * paired again. Those in `unpair` are told `unpaired` instead of getting a
 * snapshot; the node then waits for their acknowledgement as after any
 * unpairing (spec 7.6). The stream positions in the backup are not continued: both
 * streams start again under the new keys (spec 8.5).
 */
export function restoreLink(owner: Owner, keys: RecoveryKeys, archive: BackupArchive, opts: { previousSeq: number; unpair?: Iterable<string> }): LinkRestore {
  const cert = certificateOf(archive, keys.identity.identity_pk);
  if (!cert) throw new BackupError('The node certificate in this backup was not signed by your identity. The backup is not restored.');
  const unpair = new Set(opts.unpair ?? []);
  const link = new Link(owner);
  const before = owner.listDevices().length;
  const config = link.adoptAfterRestore(keys, { relay: cert.relay, previousSeq: Math.max(opts.previousSeq, cert.seq), unpair });
  const remaining = new Set(owner.listDevices().map((p) => p.id));
  let answered = 0;
  // This implementation's own note of answers that are kept for longer than 31 days (see backup.ts).
  const keepUntil = (archive.ext?.[EXT_KEY] as Partial<NodeExt> | undefined)?.answered_keep_until ?? {};
  for (const stream of archive.streams) {
    // The restored `answered` results are used (spec 10.3): a device that resends a message the old node
    // already answered gets that answer again, and the message is not applied a second time.
    if (remaining.has(stream.principal) && stream.answered) answered += link.restoreAnswered(stream.principal, stream.answered, keepUntil[stream.principal] ?? {});
  }
  return { cert_seq: config.cert.seq, relay: config.relay, reconnected: remaining.size, unpaired: before - remaining.size, answered };
}
