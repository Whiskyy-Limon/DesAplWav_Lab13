import bcrypt from "bcryptjs";

export type User = {
  id: string;
  name: string;
  email: string;
  passwordHash: string;
  failedAttempts: number;
  lockUntil: number | null; 
};

const users: User[] = [];

const MAX_ATTEMPTS = 3;                
const LOCK_TIME = 5 * 60 * 1000;       

export async function createUser(params: {
  name: string;
  email: string;
  password: string;
}) {
  const { name, email, password } = params;

  const existing = users.find((u) => u.email === email);
  if (existing) {
    throw new Error("El correo ya está registrado");
  }

  const passwordHash = await bcrypt.hash(password, 10);

  const user: User = {
    id: String(Date.now()),
    name,
    email,
    passwordHash,
    failedAttempts: 0,
    lockUntil: null,
  };

  users.push(user);
  return user;
}

export async function validateUserCredentials(
  email: string,
  password: string
) {
  const user = users.find((u) => u.email === email);

  if (!user) return null;

  if (user.lockUntil && user.lockUntil > Date.now()) {
    throw new Error("Cuenta bloqueada. Intenta de nuevo más tarde.");
  }

  const isValid = await bcrypt.compare(password, user.passwordHash);

  if (!isValid) {
    user.failedAttempts += 1;

    if (user.failedAttempts >= MAX_ATTEMPTS) {
      user.lockUntil = Date.now() + LOCK_TIME;
    }

    return null;
  }

  user.failedAttempts = 0;
  user.lockUntil = null;

  return user;
}
