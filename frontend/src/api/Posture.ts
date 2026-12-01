import type { ComponentRow, ScanSummary } from './scan'
import { summarizeComponents } from '../scanPresentation'

export type PostureTone = 'critical' | 'high' | 'medium' | 'low' | 'attention' | 'neutral' | 'clean'

export type Posture = {
  label: string // the sentence SecuritySummary shows
  badge: string // short text for the History badge
  tone: PostureTone
}

export type PostureInput = {
  vulnsOk: boolean
  total: number
  worst: string | undefined // worst risk band present, e.g. 'High'
  vulnerable: number
  unknown: number
  unassessed: number
}

const RISK_BANDS = ['Critical', 'High', 'Medium', 'Low', 'Negligible']
const SUMMARY_RISK_ORDER = ['critical', 'high', 'medium', 'low', 'negligible']

/** The one definition of "posture". Same order of checks SecuritySummary always used. */
export function posture(p: PostureInput): Posture {
  if (!p.vulnsOk) return { label: 'Assessment incomplete', badge: 'Incomplete', tone: 'neutral' }
  if (p.total === 0) return { label: 'No dependencies detected', badge: 'No dependencies', tone: 'neutral' }
  if (p.worst) {
    const tone = p.worst === 'Negligible' ? 'low' : (p.worst.toLowerCase() as PostureTone)
    return { label: `${p.worst} risk detected`, badge: p.worst, tone }
  }
  if (p.vulnerable > 0 || p.unknown > 0) {
    return { label: 'Vulnerabilities or unknown severity detected', badge: 'Review', tone: 'attention' }
  }
  if (p.unassessed > 0) return { label: 'Some components not assessed', badge: 'Partly assessed', tone: 'neutral' }
  return { label: 'No known vulnerabilities detected', badge: 'Clean', tone: 'clean' }
}

/** Input from the full component list (what SecuritySummary has when a scan is open). */
export function postureInputFromComponents(components: ComponentRow[], vulnsOk: boolean): PostureInput {
  const { counts, vulnerable, unknown, unassessed } = summarizeComponents(components, vulnsOk)
  return {
    vulnsOk,
    total: components.length,
    worst: RISK_BANDS.find((band) => (counts[band] ?? 0) > 0),
    vulnerable,
    unknown,
    unassessed,
  }
}

const capitalize = (text: string) => text.charAt(0).toUpperCase() + text.slice(1)

/** Input from the stored scan summary (what the History list has, without loading components). */
export function postureInputFromSummary(summary: ScanSummary, vulnsOk: boolean): PostureInput {
  const bands = summary.vulnerabilities_by_band ?? {}
  const worst = SUMMARY_RISK_ORDER.find((band) => (bands[band] ?? 0) > 0)
  const unknown = bands.unknown ?? 0
  const vulnerable = SUMMARY_RISK_ORDER.reduce((sum, band) => sum + (bands[band] ?? 0), 0) + unknown
  return {
    vulnsOk,
    total: summary.component_count,
    worst: worst ? capitalize(worst) : undefined,
    vulnerable,
    unknown,
    unassessed: summary.not_assessed_count,
  }
}

/** Badge for one History row; null for scans that have no result to describe yet. */
export function scanPosture(item: { status: string; summary: ScanSummary | null }): Posture | null {
  if (item.status !== 'completed' && item.status !== 'partial') return null
  if (!item.summary) return { label: 'Summary unavailable', badge: 'Unavailable', tone: 'neutral' }
  return posture(postureInputFromSummary(item.summary, item.status === 'completed'))
}