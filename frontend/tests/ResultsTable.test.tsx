import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'

import type { ComponentRow } from '../src/api/scan'
import ResultsTable from '../src/ResultsTable'
import SecuritySummary from '../src/SecuritySummary'

// --- test data -------------------------------------------------------------
// If your ComponentRow type has different fields, adjust this helper.

const row = (overrides: Partial<ComponentRow>): ComponentRow =>
  ({
    name: 'pkg',
    version: '1.0.0',
    type: 'library',
    purl: null,
    vuln_count: 0,
    severity: 'None',
    rank: -1,
    ...overrides,
  }) as ComponentRow

const vulnerable = (name: string, severity: string, rank: number) =>
  row({ name, severity, rank, vuln_count: 1 })

const clean = (name: string) => row({ name })

const CLEAN_NAMES = ['idna', 'certifi', 'urllib3']

const mixed = [
  clean('idna'),
  vulnerable('left-pad', 'Low', 1), // listed out of order on purpose
  clean('certifi'),
  vulnerable('jinja2', 'High', 3),
  clean('urllib3'),
]

const allVulnerable = [vulnerable('jinja2', 'High', 3), vulnerable('left-pad', 'Low', 1)]

const groupButton = () => screen.getByRole('button', { name: /no known vulnerabilities/ })

// --- criterion 1: collapsed automatically, shown on expand ------------------

describe('clean packages are collapsed and shown on expand', () => {
  it('hides clean packages by default and shows one summary row', () => {
    render(<ResultsTable components={mixed} />)

    expect(screen.getByRole('button', { name: /3 packages with no known vulnerabilities/ })).toHaveAttribute(
      'aria-expanded',
      'false',
    )
    for (const name of CLEAN_NAMES) {
      expect(screen.queryByText(name)).not.toBeInTheDocument()
    }
    expect(screen.getByText('jinja2')).toBeInTheDocument()
    expect(screen.getByText('left-pad')).toBeInTheDocument()
  })

  it('shows the clean packages when expanded and hides them again on collapse', async () => {
    const user = userEvent.setup()
    render(<ResultsTable components={mixed} />)

    await user.click(groupButton())
    expect(groupButton()).toHaveAttribute('aria-expanded', 'true')
    for (const name of CLEAN_NAMES) {
      expect(screen.getByText(name)).toBeInTheDocument()
    }

    await user.click(groupButton())
    for (const name of CLEAN_NAMES) {
      expect(screen.queryByText(name)).not.toBeInTheDocument()
    }
  })

  it('lists vulnerable packages first, with the clean group after them', () => {
    render(<ResultsTable components={mixed} />)

    const rows = screen.getAllByRole('row').slice(1) // skip the header row
    expect(rows[0]).toHaveTextContent('jinja2') // High
    expect(rows[1]).toHaveTextContent('left-pad') // Low
    expect(rows[2]).toHaveTextContent(/no known vulnerabilities/)
  })

  it('collapses again when a new scan result arrives', async () => {
    const user = userEvent.setup()
    const { rerender } = render(<ResultsTable components={mixed} />)

    await user.click(groupButton())
    expect(screen.getByText('idna')).toBeInTheDocument()

    // a new array is what a new scan result looks like to the component
    rerender(<ResultsTable components={[...mixed]} />)
    expect(screen.queryByText('idna')).not.toBeInTheDocument()
    expect(groupButton()).toHaveAttribute('aria-expanded', 'false')
  })

  it('shows clean packages as normal rows when the "None" filter is chosen', async () => {
    const user = userEvent.setup()
    render(<ResultsTable components={mixed} />)

    await user.selectOptions(screen.getByRole('combobox'), 'None')

    for (const name of CLEAN_NAMES) {
      expect(screen.getByText(name)).toBeInTheDocument()
    }
    expect(screen.queryByRole('button', { name: /no known vulnerabilities/ })).not.toBeInTheDocument()
  })
})

// --- criterion 2: count matches the "Clean / Safe" card ---------------------

describe('group count matches the Clean / Safe card in SecuritySummary', () => {
  it.each([
    ['a mix of packages', mixed, 3],
    ['only clean packages', [clean('idna'), clean('certifi')], 2],
    ['a single clean package', [clean('idna'), vulnerable('jinja2', 'High', 3)], 1],
  ])('agrees for %s', (_label, components, expected) => {
    render(
      <>
        <SecuritySummary components={components} vulnsOk />
        <ResultsTable components={components} />
      </>,
    )

    const card = screen.getByText('Clean / Safe').parentElement as HTMLElement
    const cardCount = Number(within(card).getByText(/^\d+$/).textContent)
    const groupCount = Number(groupButton().textContent?.match(/(\d+) packages?/)?.[1])

    expect(cardCount).toBe(expected)
    expect(groupCount).toBe(expected)
    expect(groupCount).toBe(cardCount)
  })
})

// --- criterion 3: no empty group --------------------------------------------

describe('a scan with no clean packages does not show an empty group', () => {
  it('has no group row or toggle button', () => {
    render(<ResultsTable components={allVulnerable} />)

    expect(screen.queryByText(/with no known vulnerabilities/)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /no known vulnerabilities/ })).not.toBeInTheDocument()
    expect(screen.getByText('jinja2')).toBeInTheDocument()
  })

  it('shows 0 on the Clean / Safe card', () => {
    render(<SecuritySummary components={allVulnerable} vulnsOk />)

    const card = screen.getByText('Clean / Safe').parentElement as HTMLElement
    expect(within(card).getByText('0')).toBeInTheDocument()
  })

  it('still shows the group (and no "no match" message) when everything is clean', () => {
    render(<ResultsTable components={[clean('idna'), clean('certifi')]} />)

    expect(screen.getByRole('button', { name: /2 packages with no known vulnerabilities/ })).toBeInTheDocument()
    expect(screen.queryByText('No components match this filter.')).not.toBeInTheDocument()
  })
})