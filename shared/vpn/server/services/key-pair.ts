import crypto from 'node:crypto';

export interface KeyPair {
  publicKey: string;
  privateKey: string;
}

export class VpnKeyPair {
  /**
   * Generate Curve25519 (x25519) keypair in Base64 format
   */
  static generateKeyPair(): KeyPair {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');

    // In PKCS#8 DER format, the raw 32-byte private key starts at byte offset 16
    const privDer = privateKey.export({ type: 'pkcs8', format: 'der' });
    const privBase64 = privDer.subarray(16).toString('base64');

    // In SPKI DER format, the raw 32-byte public key starts at byte offset 12
    const pubDer = publicKey.export({ type: 'spki', format: 'der' });
    const pubBase64 = pubDer.subarray(12).toString('base64');

    return {
      privateKey: privBase64,
      publicKey: pubBase64,
    };
  }

  /**
   * Derive public key from a Base64 private key
   */
  static derivePublicKey(privateKeyBase64: string): string {
    const raw = Buffer.from(privateKeyBase64, 'base64');
    const der = Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), raw]);
    const privateKey = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
    return crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).subarray(12).toString('base64');
  }
}
