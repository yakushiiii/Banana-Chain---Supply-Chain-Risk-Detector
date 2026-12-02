import { useEffect, useState } from 'react'

type BananaDrop = {
  id: number
  left: string
  delay: string
  duration: string
  size: string
}

const DROPS: BananaDrop[] = Array.from({ length: 30 }, (_, i) => {
  const delay = (i * 0.08 + (i % 5) * 0.09).toFixed(2)
  const duration = (2.2 + (i % 4) * 0.45).toFixed(2)
  const left = ((i * 37) % 96) + 2
  const sizes = ['text-2xl', 'text-3xl', 'text-4xl']

  return {
    id: i,
    left: `${left}%`,
    delay: `${delay}s`,
    duration: `${duration}s`,
    size: sizes[i % sizes.length],
  }
})

export default function BananaRain() {
  const [active, setActive] = useState(true)

  useEffect(() => {
    const timer = setTimeout(() => setActive(false), 5000)
    return () => clearTimeout(timer)
  }, [])

  if (!active) return null

  return (
    <div
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-50 overflow-hidden motion-reduce:hidden"
    >
      {DROPS.map((drop) => (
        <span
          key={drop.id}
          style={{
            left: drop.left,
            top: '-10vh',
            animation: `banana-fall ${drop.duration} linear ${drop.delay} forwards`,
          }}
          className={`absolute select-none ${drop.size}`}
        >
          🍌
        </span>
      ))}
    </div>
  )
}