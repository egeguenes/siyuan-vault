/** Dialog stand-in with controllable answers, so flows can be driven from tests. */
let nextNewPassword: any = null;
let nextRecoveryKey: string | null = null;
let nextCreateSecret: any = null;
let passwordQueue: string[] = [];

export const setNextNewPassword = (value: any) => { nextNewPassword = value; };
export const setNextRecoveryKey = (value: string | null) => { nextRecoveryKey = value; };
export const setNextCreateSecret = (value: any) => { nextCreateSecret = value; };
export const setPasswords = (values: string[]) => { passwordQueue = [...values]; };
export let lastShownSecret: any = null;
export const RECOVERY = "\u0000recovery";
export const HOW_IT_WORKS_HTML = "";
export const esc = (s: string) => String(s);
export const passwordFieldHTML = () => "";
export const bindPasswordFields = () => {};
export const passwordStrength = () => ({score: 0 as const, label: ""});
export const copySecret = async () => {};
export const showHowItWorks = () => {};
export const showRecoveryKey = async () => {};
export const showSecret = (opts: any) => { lastShownSecret = opts; };

export async function promptNewPassword() {
    const value = nextNewPassword;
    nextNewPassword = null;
    return value;
}

export async function promptPassword(opts: {verify: (pw: string) => Promise<string | null>}) {
    const pw = passwordQueue.shift() ?? null;
    if (!pw) return null;
    const error = await opts.verify(pw);
    if (error) throw new Error(error);
    return pw;
}

export async function promptRecoveryKey(_what: string, recover: (key: string) => Promise<string | null>) {
    const key = nextRecoveryKey;
    nextRecoveryKey = null;
    if (!key) return null;
    const error = await recover(key);
    if (error) throw new Error(error);
    return key;
}
export async function promptCreateSecret() {
    const value = nextCreateSecret;
    nextCreateSecret = null;
    return value;
}
