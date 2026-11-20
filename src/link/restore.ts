// The link's part of restoring a backup on a new machine (spec 7.3, steps 3 to 5).
import type { BackupArchive } from '../backup.ts';
import type { Owner } from '../owner.ts';
import { verifyNodeCert } from '../wire/pairing.ts';
import { Link } from './link.ts';

/**
 * After the archive is in the store: if the backup holds a node certificate
 * for this identity, the new node takes over from it. It generates its own
 * keys and inbox, issues the next certificate, and queues that certificate for
 * every paired device, with a snapshot to follow. Devices trust the identity
 * key, so nothing has to be paired again.
 *
 * Returns the number of devices that will be told, or undefined if the backup
 * had no usable certificate (then there is no relay to reach them through).
 */
export function restoreLink(owner: Owner, archive: BackupArchive): number | undefined {
  const cert: unknown = archive.node_cert;
  const identity = owner.identity();
  if (cert === null || !identity || !verifyNodeCert(cert) || cert.identity_pk !== identity.identity_pk) return undefined;
  new Link(owner).adoptAfterRestore(cert);
  return owner.listDevices().length;
}
