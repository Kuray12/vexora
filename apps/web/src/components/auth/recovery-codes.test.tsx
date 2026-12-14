import { fireEvent, render, screen } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

import { RecoveryCodesList } from "./recovery-codes"

const CODES = ["ABCDE-FGHJK", "23456-789AB"]

describe("RecoveryCodesList", () => {
  it("lists every code and calls onDone", () => {
    const onDone = vi.fn()
    render(<RecoveryCodesList codes={CODES} onDone={onDone} />)
    expect(screen.getAllByRole("listitem").map((li) => li.textContent)).toEqual(CODES)
    expect(screen.getByText(/shown only now/i)).toBeTruthy()
    fireEvent.click(screen.getByRole("button", { name: "I have saved these codes" }))
    expect(onDone).toHaveBeenCalledOnce()
  })

  it("copies all codes, one per line", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true })
    render(<RecoveryCodesList codes={CODES} />)
    fireEvent.click(screen.getByRole("button", { name: /copy/i }))
    expect(writeText).toHaveBeenCalledWith("ABCDE-FGHJK\n23456-789AB")
    expect(screen.queryByRole("button", { name: /saved/i })).toBeNull()
  })
})
