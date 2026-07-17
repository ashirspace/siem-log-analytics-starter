import bcrypt from 'bcryptjs';

/**
 * bcryptjs (pure JS) is used instead of a native argon2 binding so that `npm ci` inside the
 * Alpine-based Docker images never needs to compile a native addon — a real failure mode we
 * hit earlier in this project (npm's "Exit handler never called" bug surfaced specifically
 * while resolving native-dependent packages in a constrained build environment). bcrypt with
 * a modern cost factor remains an approved algorithm per the spec ("Argon2 or bcrypt").
 */
const SALT_ROUNDS = 12;

export async function hashPassword(plain: string): Promise<string> {
  return bcrypt.hash(plain, SALT_ROUNDS);
}

export async function verifyPassword(plain: string, hash: string): Promise<boolean> {
  return bcrypt.compare(plain, hash);
}
