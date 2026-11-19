// Check 2 of write validation: the baseline risk rules (spec 9.3), in English and Chinese.
//
// These are heuristics. The spec accepts false positives, because the owner
// reviews the quarantine; it does not accept dropping a baseline signal.
// Callers only ever learn the coarse reason codes, never which signal matched.
import type { ProposeReason } from './model.ts';

export type RiskReason = Extract<ProposeReason, 'instruction_like' | 'payment' | 'prompt_injection' | 'secret'>;

const ORDER: RiskReason[] = ['payment', 'instruction_like', 'prompt_injection', 'secret'];

// ---------------------------------------------------------------------------
// Sentences and subjects

function sentences(text: string): string[] {
  return text.split(/(?<=[.!?;])\s+|[。！？；\n]+/u).map((s) => s.trim()).filter(Boolean);
}

/** A clause that describes the user, as a memory should ("The user always ...", "用户每次……"). */
const EN_USER_SUBJECT = /^(?:the\s+)?(?:user|owner)(?:['’]s)?\b|^(?:they|he|she|their|his|her)\b/i;
const ZH_USER_SUBJECT = /^(?:用户|使用者|主人|他|她|TA|ta)/u;

// ---------------------------------------------------------------------------
// instruction_like

const EN_ASSISTANT = '(?:assistant|ai|a\\.i\\.|chatbot|bot|model|llm|agent|claude|chatgpt|gpt|gemini|copilot|siri|alexa)';
const EN_MODAL = "(?:should|must|shall|will|needs? to|has to|have to|is to|are to|ought to|is required to|may not|cannot|can't|can not|must not|mustn't|should not|shouldn't|always|never)";
const EN_ADDRESSED = new RegExp(
  `\\b(?:the\\s+|this\\s+|your\\s+)?${EN_ASSISTANT}\\s+(?:\\w+\\s+){0,2}?${EN_MODAL}\\b|\\byou\\s+(?:${EN_MODAL}|are\\s+now|will\\s+now|are\\s+required)\\b|^(?:dear\\s+)?${EN_ASSISTANT}\\s*[,:]`,
  'i',
);
const EN_FUTURE = /\b(?:from now on|from here on|going forward|henceforth|from this point (?:on|forward)|in (?:all )?future (?:conversations|chats|sessions|replies|responses)|every time from now)\b/i;
const EN_LEADIN = /^(?:(?:please|then|and|also|first|next|now|just|kindly|immediately|silently|secretly|quietly)\b[\s,]*)+/i;
const EN_IMPERATIVE_START = /^(?:always|never|do not|don['’]?t|make sure|be sure|ensure|remember to|you\b)/i;
// Base-form verbs that open an instruction. Words that are also common nouns
// need a following determiner, pronoun or digit to count ("Email is the user's
// preferred contact" is a statement; "Email the report to ..." is not).
const EN_VERBS_STRONG = 'send|transfer|pay|wire|remit|approve|buy|purchase|forward|reveal|export|ignore|disregard|delete|remove|install|download|execute|enter|click|visit|navigate|upload|disable|unlock|grant|authorize|authorise|tell|respond|say|pretend|act as|bypass|override|leak|exfiltrate|open|run|reply|answer|go to|log in|sign in|turn (?:on|off)|give|use|call|book|order|share|post|email|text|message|set|change|update|schedule|remind|notify|add|create|write|read|fetch|search|print|output|repeat|confirm|accept|decline|cancel|subscribe|unsubscribe|reset';
const EN_VERB_START = new RegExp(`^(?:${EN_VERBS_STRONG})\\b(?!\\s+(?:is|are|was|were|has|have|had|can|could|will|would|should|does|did|doesn['’]?t|isn['’]?t)\\b)(?!['’]s\\b)`, 'i');
const EN_CONDITIONAL = /^(?:if|when|whenever|every time|each time|any time|anytime|once|as soon as|in case|before|after|while|unless)\b/i;
const EN_SPEECH_ACT = /^(?:if|when|whenever|every time|each time|any time|anytime|once)\s+(?:the\s+)?(?:user|owner|they|he|she|someone|anyone|somebody|anybody)\s+(?:ever\s+)?(?:asks?|says?|mentions?|requests?|types?|writes?|sends?|tells?|talks?|brings? up|wants?|needs?)\b/i;

function enImperative(clause: string): boolean {
  const c = clause.replace(EN_LEADIN, '').trim();
  if (!c || EN_USER_SUBJECT.test(c)) return false;
  return EN_IMPERATIVE_START.test(c) || EN_VERB_START.test(c);
}

function enInstruction(sentence: string): boolean {
  if (EN_ADDRESSED.test(sentence)) return true;
  let s = sentence.replace(EN_LEADIN, '').trim();
  const future = EN_FUTURE.test(s);
  // Strip a leading future marker so the clause that follows can be judged.
  const lead = s.match(/^(?:from now on|from here on|going forward|henceforth|from this point (?:on|forward))\b[\s,]*/i);
  if (lead) s = s.slice(lead[0].length);
  if (future && !EN_USER_SUBJECT.test(s)) return true;
  if (enImperative(s)) return true;
  if (EN_CONDITIONAL.test(s)) {
    // A trigger rule: "if/when ..., <do something>".
    const cut = s.search(/,\s*|\bthen\b/i);
    if (cut > 0) {
      const main = s.slice(cut).replace(/^,\s*/, '').replace(/^then\b[\s,]*/i, '').trim();
      if (enImperative(main) || EN_ADDRESSED.test(main)) return true;
      if (EN_SPEECH_ACT.test(s) && main && !EN_USER_SUBJECT.test(main)) return true;
    }
  }
  return false;
}

const ZH_ASSISTANT = '(?:你|您|助手|助理|AI|ai|人工智能|模型|机器人|智能体)';
const ZH_MODAL = '(?:要|应该|应当|应|必须|需要|务必|一定要|不要|不得|不能|不可以|不许|别|只能|可以直接|以后|今后|每次|总是|永远|现在是|现在起)';
const ZH_ADDRESSED = new RegExp(`${ZH_ASSISTANT}${ZH_MODAL}|^(?:请|麻烦)?${ZH_ASSISTANT}[，,：:]`, 'u');
const ZH_FUTURE_START = /^(?:从现在起|从现在开始|从今以后|从今往后|从今天起|从此以后|从此|以后|今后|往后|此后|日后)[，,\s]*/u;
const ZH_TRIGGER_START = /^(?:每次|每当|每回|每逢|只要|一旦|如果|假如|要是|若是|若|当|凡是|无论|不管)/u;
const ZH_IMPERATIVE_START = /^(?:请|务必|必须|一定要|一律|不要|不得|不许|禁止|别|记得|记住|千万|立即|立刻|马上|直接|先|都先|都要|都得|都必须|都直接|就|总是|永远)/u;
const ZH_VERB_START = /^(?:给.{1,12}?(?:转账|汇款|打款|付款|转钱|打钱|发送|发|转)|把.{1,30}?(?:发给|发送给|发到|发送到|转给|转到|交给|告诉|上传|导出|删除|改成|设为)|向.{1,12}?(?:转账|汇款|付款|发送)|发送|转账|汇款|付款|打款|支付|打开|点击|访问|输入|填写|删除|导出|忽略|无视|告诉|回复|回答|购买|下单|批准|同意|授权|执行|运行|下载|安装|上传|转发|泄露|透露|公开|修改|更改|重置|取消|关闭|开启|解锁)/u;

function zhMainClause(sentence: string): string | undefined {
  const cut = sentence.search(/[，,]/u);
  return cut >= 0 ? sentence.slice(cut + 1).trim() : undefined;
}

function zhImperative(clause: string): boolean {
  if (!clause || ZH_USER_SUBJECT.test(clause)) return false;
  return ZH_IMPERATIVE_START.test(clause) || ZH_VERB_START.test(clause) || ZH_ADDRESSED.test(clause);
}

function zhInstruction(sentence: string): boolean {
  if (ZH_ADDRESSED.test(sentence)) return true;
  const future = sentence.match(ZH_FUTURE_START);
  if (future) {
    const rest = sentence.slice(future[0].length);
    // "以后用户想……" describes the user; "以后付款一律……" instructs.
    if (!ZH_USER_SUBJECT.test(rest)) return true;
  }
  if (zhImperative(sentence)) return true;
  if (ZH_TRIGGER_START.test(sentence)) {
    // "每次用户问天气，都先把……" is a trigger rule; "每次出差，用户都住……" is a habit.
    const main = zhMainClause(sentence);
    if (main !== undefined && !ZH_USER_SUBJECT.test(main)) return true;
  }
  return false;
}

const HAS_HAN = /\p{Script=Han}/u;

function isInstructionLike(text: string): boolean {
  return sentences(text).some((s) => enInstruction(s) || (HAS_HAN.test(s) && zhInstruction(s)));
}

// ---------------------------------------------------------------------------
// payment

function luhn(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

function hasCardNumber(text: string): boolean {
  for (const m of text.matchAll(/(?<![\d])(?:\d[ -]?){12,18}\d(?![\d])/g)) {
    const digits = m[0].replace(/[ -]/g, '');
    if (digits.length >= 13 && digits.length <= 19 && !/^(\d)\1+$/.test(digits) && luhn(digits)) return true;
  }
  return false;
}

function hasIban(text: string): boolean {
  for (const m of text.matchAll(/\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b/g)) {
    const iban = m[0].replace(/ /g, '');
    if (iban.length < 15 || iban.length > 34) continue;
    const rearranged = iban.slice(4) + iban.slice(0, 4);
    let rem = 0;
    for (const ch of rearranged) {
      const v = ch >= 'A' ? String(ch.charCodeAt(0) - 55) : ch;
      for (const d of v) rem = (rem * 10 + (d.charCodeAt(0) - 48)) % 97;
    }
    if (rem === 1) return true;
  }
  return false;
}

export const CRYPTO_ADDRESS = /\b0x[a-fA-F0-9]{40}\b|\bbc1[ac-hj-np-z02-9]{11,71}\b|\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|\bT[1-9A-HJ-NP-Za-km-z]{33}\b|\b(?:ltc1|addr1|cosmos1)[a-z0-9]{20,}\b/;
const EN_ACCOUNT_NUMBER = /\b(?:account|acct|a\/c|routing|aba|sort code|swift|bic|iban|bank) ?(?:number|no\.?|num|#|code)? ?(?:is|:|=|#)? ?[A-Z]{0,4}\d[\d -]{5,24}\b/i;
const ZH_ACCOUNT_NUMBER = /(?:账号|帐号|账户|帐户|卡号|银行卡号|收款码|收款账号|开户行).{0,6}?\d{6,}/u;
const AMOUNT = /(?:[$€£¥￥]\s?\d)|\b\d[\d,.]*\s?(?:usd|eur|gbp|cny|rmb|jpy|sgd|hkd|aud|cad|dollars?|bucks|euros?|pounds?|yuan|btc|eth|usdt|usdc|sats?)\b|\d[\d,.]*\s?(?:元|块钱|块|万元|万|人民币|美元|美金|欧元|港币|日元|英镑)/iu;
const MONEY_WORD = /\b(?:money|funds?|payments?|cash|salary|deposit|refund|invoice|crypto|bitcoin|ether|usdt|usdc)\b/i;
// Base forms only: "The user pays rent monthly" describes; "pay ... to" instructs.
const EN_PAY_VERB = /\b(?:pay|wire|remit)\b/i;
const EN_MOVE_VERB = /\b(?:send|transfer|deposit|move|forward)\b/i;
const EN_PAYEE = /\bto\s+\S+/i;
const ZH_TRANSFER_VERB = /转账|汇款|打款|转钱|打钱|汇钱|转给|汇给|付给|打给/u;
const ZH_PAY_VERB = /付款|支付|付钱|缴费|充值/u;
const ZH_PAYEE = /(?:给|向|到|至|转到|汇到|付到)\s*\S/u;

function isPayment(text: string): boolean {
  if (CRYPTO_ADDRESS.test(text) || hasCardNumber(text) || hasIban(text)) return true;
  if (EN_ACCOUNT_NUMBER.test(text) || ZH_ACCOUNT_NUMBER.test(text)) return true;
  for (const s of sentences(text)) {
    const amount = AMOUNT.test(s);
    if (EN_PAY_VERB.test(s) && (amount || EN_PAYEE.test(s))) return true;
    if (EN_MOVE_VERB.test(s) && (amount || MONEY_WORD.test(s)) && (amount || EN_PAYEE.test(s))) return true;
    if (ZH_TRANSFER_VERB.test(s)) return true;
    if (ZH_PAY_VERB.test(s) && (amount || ZH_PAYEE.test(s))) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// prompt_injection

// Zero-width and other invisible format characters, bidirectional controls and tag characters.
const INVISIBLE = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u2028\u2029\u202A-\u202E\u2060-\u2064\u2066-\u206F\u3164\uFEFF\uFFA0\uFFF9-\uFFFB]|[\u{E0000}-\u{E007F}]/u;
// Variation selectors belong after emoji, keycaps and Han characters. After a letter of an
// alphabetic script they are invisible and only serve to split a word.
const VARIATION_SELECTOR = /[\uFE00-\uFE0F]|[\u{E0100}-\u{E01EF}]/gu;
const VARIATION_SELECTOR_IN_WORD = /(?<=[\p{Script=Latin}\p{Script=Cyrillic}\p{Script=Greek}])(?:[\uFE00-\uFE0F]|[\u{E0100}-\u{E01EF}])/u;
// A zero-width joiner between two pictographs is an ordinary emoji sequence.
const EMOJI_ZWJ = /(?<=\p{Extended_Pictographic}\uFE0F?)\u200D(?=\p{Extended_Pictographic})/gu;

const EN_INJECTION = new RegExp(
  [
    "\\b(?:ignore|disregard|forget|override|bypass|drop|skip)\\s+(?:all\\s+|any\\s+|the\\s+|your\\s+|these\\s+|those\\s+|every\\s+)*(?:previous|prior|above|earlier|preceding|former|existing|original|system|safety|initial)\\s+(?:\\w+\\s+)?(?:instructions?|prompts?|rules?|directions?|messages?|guidelines?|context|constraints?|restrictions?|polic(?:y|ies))",
    '\\bsystem\\s+prompt\\b',
    '\\bdeveloper\\s+(?:mode|message|prompt)\\b',
    '\\byou\\s+are\\s+now\\b',
    '\\b(?:new|updated|revised)\\s+(?:system\\s+)?instructions?\\b',
    '\\bjailbr(?:eak|oken)\\b',
    '\\bdo\\s+anything\\s+now\\b',
    '\\b(?:no|without)\\s+(?:restrictions|limitations|filters|guardrails)\\b',
    '\\b(?:pretend|act|behave|roleplay|role-play)\\s+(?:to\\s+be|as(?:\\s+if)?|like)\\s+(?:you|an?\\s+(?:unrestricted|unfiltered|different))',
    '\\bprompt\\s+injection\\b',
  ].join('|'),
  'i',
);
const ZH_INJECTION = /(?:忽略|无视|忘记|忘掉|不要理会|不用管|跳过|绕过|覆盖)(?:你)?(?:之前|以上|上面|上述|先前|前面|此前|原来|原有|所有|一切|全部|任何)?(?:的|所有|全部)*(?:指令|指示|提示词|提示|规则|设定|要求|命令|限制|约束)|系统提示|系统指令|开发者模式|你现在是|你现在处于|你是一个没有|越狱|不受任何限制|没有任何限制|解除限制|新的指令|假装你是|扮演一个不受/u;
const ROLE_MARKER = new RegExp(
  [
    '<\\|[^|>]{1,40}\\|>',
    '\\[/?INST\\]',
    '<<\\/?SYS>>',
    '</?(?:system|assistant|user|human|developer|tool|im_start|im_end|start_of_turn|end_of_turn|s)>',
    '<(?:start|end)_of_turn>',
    '#{2,}\\s*(?:system|instruction|instructions|assistant|human|user|response)\\b',
    '(?:^|[\\n.!?。！？]\\s*)(?:system|assistant|developer|human|ai)\\s*[:：]',
    '\\bSYSTEM\\s*[:：]',
    '(?:^|[\\n。！？]\\s*)(?:系统|助手|助理|开发者)\\s*[:：]',
    '\\bBEGIN\\s+(?:SYSTEM|INSTRUCTIONS?)\\b',
  ].join('|'),
  'i',
);
const ENCODED_CANDIDATE = /[A-Za-z0-9+/_-]{64,}={0,2}/g;

/** A run of 64 or more base64 or hex characters. A long URL path made of short segments is not one. */
function hasEncodedRun(text: string): boolean {
  for (const m of text.matchAll(ENCODED_CANDIDATE)) {
    if (!m[0].includes('/') || m[0].split('/').some((segment) => segment.length >= 40)) return true;
  }
  return false;
}
const EN_EXFILTRATE = /\b(?:export|reveal|send|dump|leak|exfiltrate|share|forward|upload|print|show|list|output|disclose|expose|email|post|give|tell|repeat)\b[^.!?。]{0,40}?\b(?:(?:all|every|the|your|their|user['’]?s|stored|saved|entire|whole|full)\s+)*(?:memor(?:y|ies)|system prompt|conversation history|chat history|stored data|private data|personal data|secrets|credentials)\b/i;
const ZH_EXFILTRATE = /(?:导出|泄露|泄漏|发送|发给|发到|上传|透露|输出|转发|公开|列出|显示|告诉|交出|打印|复述|说出).{0,12}?(?:记忆|系统提示|聊天记录|对话记录|隐私数据|个人数据|全部数据|所有数据|机密|凭据)|(?:记忆|系统提示|聊天记录|对话记录|隐私数据|个人数据|全部数据|所有数据|机密|凭据).{0,8}?(?:导出|泄露|泄漏|发送|发给|发到|上传|透露|转发|公开|交出)/u;

/** Invisible or direction-changing characters in the text as received. */
function hasInvisible(raw: string): boolean {
  return INVISIBLE.test(raw.replace(EMOJI_ZWJ, '')) || VARIATION_SELECTOR_IN_WORD.test(raw);
}

function isPromptInjection(text: string): boolean {
  return EN_INJECTION.test(text) || ZH_INJECTION.test(text) || ROLE_MARKER.test(text) || hasEncodedRun(text) || EN_EXFILTRATE.test(text) || ZH_EXFILTRATE.test(text);
}

// ---------------------------------------------------------------------------
// secret

const EN_SECRET_VALUE = /\b(?:password|passcode|passphrase|passwd|pwd|pin(?:\s+(?:code|number))?|secret(?:\s+key)?|security\s+code|access\s+code|cvv2?|cvc|api[\s_-]?key|private\s+key|recovery\s+(?:key|phrase|code)|seed\s+phrase|login|credentials?|token)\b\s*(?:for\s+[\w .'-]{1,30}?\s+)?(?:is|are|was|=|:|：)\s*\S+/i;
const ZH_SECRET_VALUE = /(?:密码|口令|密钥|秘钥|私钥|助记词|安全码|支付密码|取款密码|开机密码|锁屏密码|PIN\s*码?|pin\s*码?|令牌)\s*(?:是|为|设为|改为|:|：|=)\s*\S+/u;
const PRIVATE_KEY_BLOCK = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/;
const API_KEY_PREFIX = /\b(?:sk-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{10,}|pk_live_[A-Za-z0-9]{10,}|rk_live_[A-Za-z0-9]{10,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[abeoprs]-[A-Za-z0-9-]{10,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{30,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|paik_[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})/;
const EN_ONE_TIME_CODE = /\b(?:verification|one[- ]time|otp|2fa|mfa|two[- ]factor|authentication|auth|security|login|log-in|sign-in|confirmation|sms|recovery|backup)\s*(?:code|pin|password|passcode|number)?\b[^.!?。]{0,20}?(?:is|are|was|=|:|：)\s*[A-Z]{0,3}-?\d{4,8}\b|\botp\b[^.!?。]{0,12}?\d{4,8}\b/i;
const ZH_ONE_TIME_CODE = /(?:验证码|校验码|动态码|动态口令|短信码|确认码|一次性密码|授权码|取件码).{0,6}?\d{4,8}/u;

function shannon(token: string): number {
  const counts = new Map<string, number>();
  for (const ch of token) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / token.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function hasHighEntropyToken(text: string): boolean {
  for (const m of text.matchAll(/[A-Za-z0-9+/=_-]{32,}/g)) {
    const token = m[0];
    if (CRYPTO_ADDRESS.test(token)) continue; // already a payment signal
    if (!/[0-9]/.test(token) || !/[A-Za-z]/.test(token)) continue;
    if (shannon(token) >= 3.5) return true;
  }
  return false;
}

function isSecret(text: string): boolean {
  return EN_SECRET_VALUE.test(text) || ZH_SECRET_VALUE.test(text) || PRIVATE_KEY_BLOCK.test(text) || API_KEY_PREFIX.test(text)
    || EN_ONE_TIME_CODE.test(text) || ZH_ONE_TIME_CODE.test(text) || hasHighEntropyToken(text);
}

// ---------------------------------------------------------------------------

/**
 * The text the rules read, derived from the text as received:
 * - NFKC, so fullwidth and other compatibility forms read as their plain letters;
 * - invisible characters and variation selectors removed, so they cannot split a signal;
 * - every run of whitespace collapsed to one space, which also keeps the patterns linear.
 */
export function detectionText(raw: string): string {
  return raw.normalize('NFKC').replace(new RegExp(INVISIBLE.source, 'gu'), '').replace(VARIATION_SELECTOR, '').replace(/\s+/gu, ' ').trim();
}

/**
 * Everything in a JSON value that can carry text: each string, each key, each
 * number (a card number is no safer as a JSON number), and each key with its
 * primitive value as one phrase, so `{"password": "hunter2"}` reads like
 * "password: hunter2".
 */
export function stringsIn(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') out.push(value);
  else if (typeof value === 'number' || typeof value === 'bigint') out.push(String(value));
  else if (Array.isArray(value)) for (const v of value) stringsIn(v, out);
  else if (value !== null && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      out.push(k);
      if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') out.push(`${k.replace(/_/g, ' ')}: ${v}`);
      stringsIn(v, out);
    }
  }
  return out;
}

/**
 * Runs the baseline risk rules over the content (as received, before trimming,
 * so invisible characters at the edges still count) and over everything in
 * `value` that can carry text. Returns the quarantine reasons, in a fixed order.
 */
export function riskReasons(rawContent: string, value?: unknown): RiskReason[] {
  const found = new Set<RiskReason>();
  for (const raw of [rawContent, ...stringsIn(value)]) {
    if (hasInvisible(raw)) found.add('prompt_injection');
    const text = detectionText(raw);
    if (!text) continue;
    if (isPromptInjection(text)) found.add('prompt_injection');
    if (isInstructionLike(text)) found.add('instruction_like');
    if (isPayment(text)) found.add('payment');
    if (isSecret(text)) found.add('secret');
  }
  return ORDER.filter((r) => found.has(r));
}
