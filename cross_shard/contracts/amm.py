from dataclasses import dataclass
@dataclass
class AMMState:
    reserve_x: int = 1_000_000
    reserve_y: int = 1_000_000
    fee_bps: int = 30

def swap_x_for_y(state: AMMState, amount_in: int) -> int:
    amount_in_after_fee = amount_in * (10000 - state.fee_bps) // 10000
    amount_out = state.reserve_y * amount_in_after_fee // (state.reserve_x + amount_in_after_fee)
    state.reserve_x += amount_in_after_fee
    state.reserve_y -= amount_out
    return amount_out
