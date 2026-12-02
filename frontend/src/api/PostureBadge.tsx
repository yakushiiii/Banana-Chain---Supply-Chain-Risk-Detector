import type { Posture, PostureTone } from './Posture'

const TONE: Record<PostureTone, string> = {
  critical: 'bg-red-100 text-red-800 ring-red-600/30',
  high: 'bg-orange-100 text-orange-800 ring-orange-600/30',
  medium: 'bg-yellow-100 text-yellow-800 ring-yellow-600/30',
  low: 'bg-blue-100 text-blue-800 ring-blue-600/30',
  attention: 'bg-gray-100 text-gray-800 ring-gray-500/30',
  neutral: 'bg-gray-100 text-gray-700 ring-gray-400/30',
  clean: 'bg-green-100 text-green-800 ring-green-600/30',
}

export default function PostureBadge({ posture }: { posture: Posture }) {
  return (
    <span
      title={posture.label}
      className={`rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${TONE[posture.tone]}`}
    >
      {posture.badge}
    </span>
  )
}