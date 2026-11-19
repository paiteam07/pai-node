// Content classification for sensitivity (spec 4.3, 9.5): recognises health,
// finance and identity content, in English and Chinese, so that a memory filed
// under a less sensitive category is raised and waits for the owner.
//
// The spec leaves the reference rules open (OPEN-QUESTIONS, "Content
// classifier"). These are this node's baseline rules; a node MAY add better ones.
import { detectionText, stringsIn } from './risk.ts';

export type SensitiveClass = 'health' | 'finance' | 'identity';

export interface Classification {
  class: SensitiveClass;
  /** Where the owner might file it instead. */
  suggested_category: string;
}

const HEALTH_EN = new RegExp(
  [
    // conditions and diagnoses
    '\\b(?:diabet(?:es|ic)|cancer|tumou?r|leukemia|lymphoma|asthma|depress(?:ion|ed)|anxiety disorder|panic (?:attack|disorder)|bipolar|schizophreni[ac]|adhd|autis(?:m|tic)|epilep(?:sy|tic)|seizures?|hypertension|high blood pressure|heart (?:disease|attack|condition|failure)|stroke|arthritis|migraines?|insomnia|sleep apnea|hiv|aids|hepatitis|tuberculosis|covid|alzheimer|dementia|parkinson|multiple sclerosis|crohn|ibs|celiac|eczema|psoriasis|anemia|anaemia|thyroid|pcos|endometriosis|infertil(?:e|ity)|pregnan(?:t|cy)|miscarriage|ptsd|ocd|eating disorder|anorexi[ac]|bulimi[ac]|addict(?:ion|ed)|alcoholi(?:c|sm)|allerg(?:y|ies|ic)|intoleran(?:t|ce)|disabilit(?:y|ies)|chronic (?:pain|illness|condition|disease)|high cholesterol|obes(?:e|ity))\\b',
    '\\b(?:diagnos(?:ed|is|es)|suffers? from|symptoms?|medical (?:condition|history|record)|disorder|syndrome|illness|disease|infection|surgery|chemotherapy|radiotherapy|dialysis|transplant|rehab|hospitali[sz]ed|in remission|blood (?:pressure|sugar|glucose|test|type)|heart rate|cholesterol|bmi|body mass index)\\b',
    // medication
    '\\b(?:medications?|medicines?|prescri(?:bed|ption)s?|dosage|dose of|pills?|injections?|insulin|inhaler|antidepressants?|antibiotics?|antihistamines?|painkillers?|opioids?|steroids?|beta blockers?|blood thinners?|contracepti(?:on|ve)|chemo|vaccin(?:e|ated|ation))\\b',
    '\\b\\d+(?:\\.\\d+)?\\s?(?:mg|mcg|µg|ml|iu)\\b',
    '\\b\\w+(?:statin|prazole|sartan|olol|cillin|mycin|oxetine|azepam|triptan|formin|gliptin|dipine)\\b',
    '\\b(?:metformin|ozempic|wegovy|sertraline|fluoxetine|prozac|zoloft|xanax|adderall|ritalin|lisinopril|amlodipine|omeprazole|levothyroxine|ibuprofen|paracetamol|acetaminophen|aspirin|warfarin|lithium)\\b',
    '\\b(?:sees?|seeing|visits?) (?:a |an |the |their |his |her )?(?:therapist|psychiatrist|psychologist|oncologist|cardiologist|neurologist|counsell?or)\\b',
  ].join('|'),
  'i',
);
const HEALTH_ZH = /糖尿病|高血压|高血脂|心脏病|冠心病|癌症|癌|肿瘤|白血病|哮喘|抑郁|焦虑症|躁郁|双相|精神分裂|自闭症|多动症|癫痫|中风|脑梗|关节炎|偏头痛|失眠症|艾滋|乙肝|肝炎|肺结核|阿尔茨海默|老年痴呆|帕金森|甲状腺|痛风|贫血|怀孕|孕期|流产|不孕|过敏|残疾|慢性病|确诊|诊断|病史|病历|症状|患有|患了|得了.{0,8}病|生病|住院|手术|化疗|放疗|透析|康复治疗|心理医生|心理咨询|精神科|看病|就诊|复诊|体检报告|血压|血糖|血脂|心率|胆固醇|服药|吃药|用药|在吃.{0,10}药|服用|药物|处方|胰岛素|抗抑郁|降压药|降糖药|安眠药|止痛药|抗生素|激素|疫苗|毫克/u;

const FINANCE_EN = new RegExp(
  [
    '\\b(?:earns?|earning|earned|is paid|gets paid|takes home)\\b[^.!?]{0,30}?\\d',
    '\\bmakes\\b[^.!?]{0,20}?(?:[$€£¥]\\s?\\d|\\d[\\d,.]*\\s?(?:k\\b|usd|dollars|a year|per year|a month|per month|annually))',
    '\\b(?:salary|income|wages?|paycheck|pay ?check|bonus|net worth|take-home pay|pension|inheritance|stock options?|equity grant)\\b',
    '\\b(?:in debt|debts?|owes?|owed|loan|loans|mortgage|overdraft|bankrupt(?:cy)?|credit (?:score|limit|card debt|rating)|arrears)\\b',
    '\\b(?:bank|account|savings|checking|brokerage|portfolio|401k|401\\(k\\)|ira|investment) (?:account )?balance\\b',
    '\\b(?:has|holds|saved|owns)\\b[^.!?]{0,20}?(?:[$€£¥]\\s?\\d|\\d[\\d,.]*\\s?(?:usd|dollars|euros|pounds))[^.!?]{0,20}?\\b(?:in savings|in the bank|in stocks|in crypto|invested)\\b',
    '\\btax (?:return|bracket|debt|bill)\\b',
  ].join('|'),
  'i',
);
const FINANCE_ZH = /收入|工资|月薪|年薪|薪水|薪资|薪酬|奖金|年终奖|存款|余额|负债|欠款|欠债|欠了|贷款|房贷|车贷|网贷|花呗|信用卡额度|信用评分|征信|身家|净资产|资产状况|理财账户|股票账户|持仓|养老金|公积金|个税|破产/u;

const IDENTITY_EN = new RegExp(
  [
    '\\bpassport\\s*(?:number|no\\.?|num|#|id)\\b',
    '\\bpassport\\b[^.!?]{0,20}?\\b[A-Z]{0,2}\\d{6,9}\\b',
    '\\b(?:social security|ssn|national (?:id|identity|insurance)|nric|fin number|tax id|taxpayer id|tin|itin|driver[\'’]?s? licen[sc]e|driving licen[sc]e|id card|identity card|resident(?:ce)? permit|green card|visa)\\s*(?:number|no\\.?|num|#)\\b',
    '\\b(?:ssn|social security number|nric|national id)\\b[^.!?]{0,12}?(?:is|:|=)',
    '\\b\\d{3}-\\d{2}-\\d{4}\\b',
    '\\b(?:fingerprints?|face ?id|facial (?:scan|recognition|template)|iris scan|retina scan|biometrics?|voiceprint|dna (?:profile|sample|test))\\b',
  ].join('|'),
  'i',
);
const IDENTITY_ZH = /护照号|护照号码|护照.{0,6}[A-Z]\d{7,8}|身份证号|身份证号码|身份证|社保号|社保卡号|驾照号|驾驶证号|驾驶证编号|居住证号|港澳通行证|军官证|户口本|指纹|人脸信息|面部识别|虹膜|声纹|生物特征|生物识别|(?<!\d)\d{17}[\dXx](?!\d)/u;

const SUGGEST: Record<SensitiveClass, (text: string) => string> = {
  health: () => 'health.medical',
  finance: () => 'finance',
  identity: () => 'identity',
};

/**
 * Returns the restricted class the text belongs to, if any. Identity is
 * checked first, then health, then finance; all three are `restricted`, so the
 * order only affects the suggested category.
 */
export function classify(content: string, value?: unknown): Classification | undefined {
  // Read through the same normalization as the risk rules, so compatibility forms cannot hide a term.
  const text = [content, ...stringsIn(value)].map(detectionText).join(' . ');
  let cls: SensitiveClass | undefined;
  if (IDENTITY_EN.test(text) || IDENTITY_ZH.test(text)) cls = 'identity';
  else if (HEALTH_EN.test(text) || HEALTH_ZH.test(text)) cls = 'health';
  else if (FINANCE_EN.test(text) || FINANCE_ZH.test(text)) cls = 'finance';
  if (!cls) return undefined;
  return { class: cls, suggested_category: SUGGEST[cls](text) };
}
