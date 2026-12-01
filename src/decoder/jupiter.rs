use crate::decoder::InstructionDecoder;
use crate::types::{DecodedInstruction, Dex, InstructionKind};
use solana_sdk::pubkey::Pubkey;

const PROGRAM_ID: &str = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4";

// sha256("global:<method>")[..8]
//
// v1 family: args are `route_plan: Vec<RoutePlanStep>` first, then the fixed
// fields, so the amounts sit at the TAIL of the data.
const ROUTE_DISC: [u8; 8] = [229, 23, 203, 151, 122, 227, 173, 42];
const ROUTE_WITH_TOKEN_LEDGER_DISC: [u8; 8] = [150, 86, 71, 116, 167, 93, 14, 104];
const EXACT_OUT_ROUTE_DISC: [u8; 8] = [208, 51, 239, 151, 123, 43, 237, 92];
const SHARED_ACCOUNTS_ROUTE_DISC: [u8; 8] = [193, 32, 155, 51, 65, 214, 156, 129];
const SHARED_ACCOUNTS_ROUTE_WITH_TOKEN_LEDGER_DISC: [u8; 8] =
    [230, 121, 143, 80, 119, 159, 106, 170];
const SHARED_ACCOUNTS_EXACT_OUT_DISC: [u8; 8] = [176, 209, 105, 168, 154, 125, 69, 62];

// v2 family: the fixed fields come FIRST and `route_plan: Vec<RoutePlanStepV2>`
// is last, so the amounts sit right after the discriminator (and after the
// `id: u8` for shared-accounts variants). The account layout also changed:
// both mints are present and the token program(s) moved after them.
const ROUTE_V2_DISC: [u8; 8] = [187, 100, 250, 204, 49, 196, 175, 20];
const ROUTE_WITH_TOKEN_LEDGER_V2_DISC: [u8; 8] = [152, 12, 164, 121, 74, 103, 173, 205];
const EXACT_OUT_ROUTE_V2_DISC: [u8; 8] = [157, 138, 184, 82, 21, 244, 243, 36];
const SHARED_ACCOUNTS_ROUTE_V2_DISC: [u8; 8] = [209, 152, 83, 147, 124, 254, 216, 233];
const SHARED_ACCOUNTS_ROUTE_WITH_TOKEN_LEDGER_V2_DISC: [u8; 8] =
    [121, 247, 224, 5, 208, 234, 66, 252];
const SHARED_ACCOUNTS_EXACT_OUT_V2_DISC: [u8; 8] = [53, 96, 229, 202, 216, 187, 250, 24];

/// Which instruction family the discriminator belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Variant {
    /// v1 `route*`: [1] = user, [5] = destination mint (no source mint).
    Route,
    /// v1 `shared_accounts_*`: [2] = user, [7] = source mint, [8] = destination mint.
    SharedRoute,
    /// v2 `route*_v2`: [0] = user, [3] = source mint, [4] = destination mint.
    RouteV2,
    /// v2 `shared_accounts_*_v2`: [1] = user, [6] = source mint, [7] = destination mint.
    SharedRouteV2,
}

/// How the fixed argument fields are laid out.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Args {
    /// `in_amount: u64, quoted_out_amount: u64, slippage_bps: u16, ...`
    ExactIn,
    /// `out_amount: u64, quoted_in_amount: u64, slippage_bps: u16, ...`
    ExactOut,
    /// `quoted_out_amount: u64, slippage_bps: u16, ...` (in_amount comes from the token ledger)
    TokenLedger,
}

/// Parsed amounts: (input_amount, output_amount, slippage_bps)
type Amounts = (Option<u64>, Option<u64>, Option<u32>);

pub struct JupiterDecoder {
    program_id: Pubkey,
}

impl Default for JupiterDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl JupiterDecoder {
    pub fn new() -> Self {
        Self {
            program_id: PROGRAM_ID.parse().expect("valid jupiter program ID"),
        }
    }
}

fn is_sol(mint: &Pubkey) -> bool {
    let wsol: Pubkey = "So11111111111111111111111111111111111111112"
        .parse()
        .unwrap();
    *mint == solana_sdk::system_program::ID || *mint == wsol
}

fn classify(disc: &[u8]) -> Option<(Variant, Args)> {
    let v = match disc {
        d if d == ROUTE_DISC => (Variant::Route, Args::ExactIn),
        d if d == ROUTE_WITH_TOKEN_LEDGER_DISC => (Variant::Route, Args::TokenLedger),
        d if d == EXACT_OUT_ROUTE_DISC => (Variant::Route, Args::ExactOut),
        d if d == SHARED_ACCOUNTS_ROUTE_DISC => (Variant::SharedRoute, Args::ExactIn),
        d if d == SHARED_ACCOUNTS_ROUTE_WITH_TOKEN_LEDGER_DISC => {
            (Variant::SharedRoute, Args::TokenLedger)
        }
        d if d == SHARED_ACCOUNTS_EXACT_OUT_DISC => (Variant::SharedRoute, Args::ExactOut),
        d if d == ROUTE_V2_DISC => (Variant::RouteV2, Args::ExactIn),
        d if d == ROUTE_WITH_TOKEN_LEDGER_V2_DISC => (Variant::RouteV2, Args::TokenLedger),
        d if d == EXACT_OUT_ROUTE_V2_DISC => (Variant::RouteV2, Args::ExactOut),
        d if d == SHARED_ACCOUNTS_ROUTE_V2_DISC => (Variant::SharedRouteV2, Args::ExactIn),
        d if d == SHARED_ACCOUNTS_ROUTE_WITH_TOKEN_LEDGER_V2_DISC => {
            (Variant::SharedRouteV2, Args::TokenLedger)
        }
        d if d == SHARED_ACCOUNTS_EXACT_OUT_V2_DISC => (Variant::SharedRouteV2, Args::ExactOut),
        _ => return None,
    };
    Some(v)
}

impl InstructionDecoder for JupiterDecoder {
    fn program_id(&self) -> Pubkey {
        self.program_id
    }

    fn dex(&self) -> Dex {
        Dex::JupiterV6
    }

    fn decode(
        &self,
        accounts: &[Pubkey],
        instruction_accounts: &[u8],
        data: &[u8],
        signature: &str,
        slot: u64,
    ) -> Option<DecodedInstruction> {
        if data.len() < 8 {
            return None;
        }

        let (variant, args) = classify(&data[..8])?;
        let body = &data[8..];

        let (user_idx, source_mint_idx, dest_mint_idx) = match variant {
            Variant::Route => (1, None, 5),
            Variant::SharedRoute => (2, Some(7), 8),
            Variant::RouteV2 => (0, Some(3), 4),
            Variant::SharedRouteV2 => (1, Some(6), 7),
        };

        let resolve = |ix_idx: usize| -> Option<Pubkey> {
            let acct_idx = *instruction_accounts.get(ix_idx)? as usize;
            accounts.get(acct_idx).copied()
        };

        let authority = resolve(user_idx)?;
        let dest_mint = resolve(dest_mint_idx)?;
        let source_mint = match source_mint_idx {
            Some(i) => Some(resolve(i)?),
            None => None,
        };

        let (input_amount, output_amount, slippage_bps) = match variant {
            // v1 `route*`: fixed fields at the tail, no leading id.
            Variant::Route => Self::parse_tail(body, args),
            // v1 `shared_accounts_*`: same tail layout; the leading `id: u8` is irrelevant.
            Variant::SharedRoute => Self::parse_tail(body, args),
            // v2 `route*_v2`: fixed fields immediately after the discriminator.
            Variant::RouteV2 => Self::parse_head(body, args),
            // v2 `shared_accounts_*_v2`: `id: u8` then the fixed fields.
            Variant::SharedRouteV2 => Self::parse_head(body.get(1..)?, args),
        };

        // Direction: SOL in → Buy of dest; otherwise Sell of source (or, when
        // the source mint is unknown, Buy of dest unless dest is SOL).
        let (kind, mint) = match source_mint {
            Some(src) if is_sol(&src) => (InstructionKind::Buy, dest_mint),
            Some(src) => (InstructionKind::Sell, src),
            None if is_sol(&dest_mint) => (InstructionKind::Sell, dest_mint),
            None => (InstructionKind::Buy, dest_mint),
        };

        Some(DecodedInstruction {
            dex: Dex::JupiterV6,
            kind,
            signature: signature.to_string(),
            slot,
            mint,
            input_mint: source_mint,
            output_mint: Some(dest_mint),
            input_amount,
            output_amount,
            slippage_bps,
            authority,
        })
    }
}

impl JupiterDecoder {
    fn u64_at(b: &[u8], off: usize) -> Option<u64> {
        b.get(off..off + 8)
            .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
    }

    fn u16_at(b: &[u8], off: usize) -> Option<u32> {
        b.get(off..off + 2)
            .map(|s| u16::from_le_bytes(s.try_into().unwrap()) as u32)
    }

    /// v1: `route_plan` is first (variable length), fixed fields are at the tail:
    /// - ExactIn/ExactOut: amount(8) + quoted(8) + slippage_bps(2) + platform_fee_bps(1) = 19 bytes
    /// - TokenLedger:      quoted_out(8) + slippage_bps(2) + platform_fee_bps(1) = 11 bytes
    ///
    /// Note: trailing junk bytes skew these amounts.
    fn parse_tail(body: &[u8], args: Args) -> Amounts {
        match args {
            Args::ExactIn | Args::ExactOut => {
                let Some(start) = body.len().checked_sub(19) else {
                    return (None, None, None);
                };
                let tail = &body[start..];
                let first = Self::u64_at(tail, 0);
                let second = Self::u64_at(tail, 8);
                let slippage = Self::u16_at(tail, 16);
                match args {
                    Args::ExactIn => (first, second, slippage),
                    _ => (second, first, slippage),
                }
            }
            Args::TokenLedger => {
                let Some(start) = body.len().checked_sub(11) else {
                    return (None, None, None);
                };
                let tail = &body[start..];
                (None, Self::u64_at(tail, 0), Self::u16_at(tail, 8))
            }
        }
    }

    /// v2: fixed fields come first, `route_plan` is last:
    /// - ExactIn/ExactOut: amount(8) + quoted(8) + slippage_bps(2) + platform_fee_bps(2) + positive_slippage_bps(2) + route_plan
    /// - TokenLedger:      quoted_out(8) + slippage_bps(2) + ... + route_plan
    fn parse_head(body: &[u8], args: Args) -> Amounts {
        match args {
            Args::ExactIn => (
                Self::u64_at(body, 0),
                Self::u64_at(body, 8),
                Self::u16_at(body, 16),
            ),
            Args::ExactOut => (
                Self::u64_at(body, 8),
                Self::u64_at(body, 0),
                Self::u16_at(body, 16),
            ),
            Args::TokenLedger => (None, Self::u64_at(body, 0), Self::u16_at(body, 8)),
        }
    }
}

#[cfg(test)]
mod tests {
    //! Fixtures are real mainnet instructions captured 2026-12-01 and cross-checked
    //! against `getTransaction` token-balance deltas.
    use super::*;

    const USDC: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
    const WSOL: &str = "So11111111111111111111111111111111111111112";
    const TOKEN: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
    const TOKEN_2022: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
    const EVENT_AUTHORITY: &str = "D8cy77BBepLMngZx6ZukaTff5hCt1HrWyKk3Hnd9oitf";

    fn pk(s: &str) -> Pubkey {
        s.parse().unwrap()
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Build (accounts, instruction_accounts) where instruction account i maps to accounts[i].
    fn identity_accounts(keys: &[&str]) -> (Vec<Pubkey>, Vec<u8>) {
        let accounts: Vec<Pubkey> = keys.iter().map(|k| pk(k)).collect();
        let ix_accounts: Vec<u8> = (0..keys.len() as u8).collect();
        (accounts, ix_accounts)
    }

    fn decode(keys: &[&str], data: &[u8]) -> Option<DecodedInstruction> {
        let (accounts, ix) = identity_accounts(keys);
        JupiterDecoder::new().decode(&accounts, &ix, data, "sig", 1)
    }

    #[test]
    fn route_v2_sol_to_token_is_buy_with_head_amounts() {
        // sig 3NFhvw7gRJEPb9nM…: 0.1 SOL -> AbVVga…pump, 1-step route plan
        let user = "fU1CBVmxcNG1s4iSBXMtU2MHzFWGweMmmU8W8RUACiW";
        let token = "AbVVga6MZPEVGZWUdKbgBhX52XbpyWU9h7yvAJcUpump";
        let keys = [
            user,
            "FwEnJkAQ1gHveKfQNjyEoxc9pVXjUusurnXRMxSu6QyV",
            "DevYhSKcxtQj6gWPTwLbfmAmkCkmWuSnR5789cbkysbF",
            WSOL,
            token,
            TOKEN,
            TOKEN_2022,
            PROGRAM_ID,
            EVENT_AUTHORITY,
            PROGRAM_ID,
        ];
        let mut data = ROUTE_V2_DISC.to_vec();
        data.extend(hex(
            "00e1f5050000000084d1fe402e00000032063200000001000000c10110270001",
        ));

        let d = decode(&keys, &data).expect("decodes");
        assert_eq!(d.kind, InstructionKind::Buy);
        assert_eq!(d.mint, pk(token));
        assert_eq!(d.input_mint, Some(pk(WSOL)));
        assert_eq!(d.output_mint, Some(pk(token)));
        assert_eq!(d.authority, pk(user));
        assert_eq!(d.input_amount, Some(100_000_000));
        assert_eq!(d.output_amount, Some(0x2e40fed184));
        assert_eq!(d.slippage_bps, Some(1586));
    }

    #[test]
    fn shared_accounts_route_v2_token_to_sol_is_sell_with_id_prefix() {
        // sig 2BqNPGZdm3RtRTVs…: 70.209890 USDC -> SOL via shared accounts (id = 5)
        let authority_pda = "CapuXNQoDviLvU1PxFiizLgPNQCxrsag1uMeyk6zLVps";
        let user = "6aQtW5iAbWYnymVJHPSUPM44dC1XDE7B4TjHrFGoTZm6";
        let keys = [
            authority_pda,
            user,
            "E1mSWaVKrup8cKeeYJbMzouafH3vwC6APzZZRq3We2kQ",
            "Gjmjory7TWKJXD2Jc6hKzAG991wWutFhtbXudzJqgx3p",
            "91bUbswo6Di8235jAPwim1At4cPZLbG2pkpneyqKg4NQ",
            "Ums3enBfWc5woWBesBXkMTQcEoDJM31efs7Sx18bA2G",
            USDC,
            WSOL,
            TOKEN,
            TOKEN,
            EVENT_AUTHORITY,
            PROGRAM_ID,
        ];
        let mut data = SHARED_ACCOUNTS_ROUTE_V2_DISC.to_vec();
        data.extend(hex(
            "0562512f0400000000d46749390000000064000000000002000000a1000100000010270001cd0010270102",
        ));

        let d = decode(&keys, &data).expect("decodes");
        assert_eq!(d.kind, InstructionKind::Sell);
        assert_eq!(d.mint, pk(USDC));
        assert_eq!(d.input_mint, Some(pk(USDC)));
        assert_eq!(d.output_mint, Some(pk(WSOL)));
        assert_eq!(d.authority, pk(user));
        assert_eq!(d.input_amount, Some(70_209_890));
        assert_eq!(d.output_amount, Some(961_112_020));
        assert_eq!(d.slippage_bps, Some(100));
    }

    #[test]
    fn route_v1_reads_tail_amounts_and_dest_mint_at_5() {
        // sig 2Eit7xrtvivGnpCE…: route(3 steps) -> USDC, in=0x068eda56 out=0x068edbf0 slippage=0
        let user = "A8A9GoxfmcjY2QAQ8tYS98SqDBF6hUFDmxAKBsLw29sL";
        let keys = [
            TOKEN,
            user,
            "2C2XmDTiVeEzeQ1Beik7RGKhctczUrqseAgTQRMSm1wx",
            "HFV9eypAZYeSepMqCzeovSshi2wSJZ3KcjzxmjgHGo4",
            PROGRAM_ID,
            USDC,
            PROGRAM_ID,
            EVENT_AUTHORITY,
            PROGRAM_ID,
        ];
        let mut data = ROUTE_DISC.to_vec();
        data.extend(hex(
            "03000000740064000197016401022f010064020356da8e0600000000f0db8e0600000000000000",
        ));

        let d = decode(&keys, &data).expect("decodes");
        assert_eq!(d.kind, InstructionKind::Buy);
        assert_eq!(d.mint, pk(USDC));
        assert_eq!(d.input_mint, None);
        assert_eq!(d.authority, pk(user));
        assert_eq!(d.input_amount, Some(0x068eda56));
        assert_eq!(d.output_amount, Some(0x068edbf0));
        assert_eq!(d.slippage_bps, Some(0));
    }

    #[test]
    fn exact_out_swaps_amount_order() {
        // Synthetic: v1 exact_out_route with out_amount=1000, quoted_in=2000.
        let keys = [
            TOKEN,
            "A8A9GoxfmcjY2QAQ8tYS98SqDBF6hUFDmxAKBsLw29sL",
            PROGRAM_ID,
            PROGRAM_ID,
            PROGRAM_ID,
            USDC,
        ];
        let mut data = EXACT_OUT_ROUTE_DISC.to_vec();
        data.extend(hex("00000000")); // empty route plan
        data.extend(1000u64.to_le_bytes());
        data.extend(2000u64.to_le_bytes());
        data.extend(50u16.to_le_bytes());
        data.push(0);

        let d = decode(&keys, &data).expect("decodes");
        assert_eq!(d.input_amount, Some(2000));
        assert_eq!(d.output_amount, Some(1000));
        assert_eq!(d.slippage_bps, Some(50));
    }

    #[test]
    fn token_ledger_has_no_input_amount() {
        let keys = [
            TOKEN,
            "A8A9GoxfmcjY2QAQ8tYS98SqDBF6hUFDmxAKBsLw29sL",
            PROGRAM_ID,
            PROGRAM_ID,
            PROGRAM_ID,
            USDC,
        ];
        let mut data = ROUTE_WITH_TOKEN_LEDGER_DISC.to_vec();
        data.extend(hex("00000000"));
        data.extend(777u64.to_le_bytes());
        data.extend(25u16.to_le_bytes());
        data.push(0);

        let d = decode(&keys, &data).expect("decodes");
        assert_eq!(d.input_amount, None);
        assert_eq!(d.output_amount, Some(777));
        assert_eq!(d.slippage_bps, Some(25));
    }

    #[test]
    fn unknown_discriminator_is_ignored() {
        // set_token_ledger
        let keys = [TOKEN, USDC, USDC, USDC, USDC, USDC, USDC, USDC, USDC];
        let data = [228u8, 85, 185, 112, 78, 79, 77, 2];
        assert!(decode(&keys, &data).is_none());
    }

    #[test]
    fn short_or_truncated_data_does_not_panic() {
        let keys = [TOKEN, USDC, USDC, USDC, USDC, USDC, USDC, USDC, USDC];
        assert!(decode(&keys, &[1, 2, 3]).is_none());
        let d = decode(&keys, &ROUTE_DISC).expect("decodes with no amounts");
        assert_eq!(d.input_amount, None);
        let d = decode(&keys, &ROUTE_V2_DISC).expect("decodes with no amounts");
        assert_eq!(d.input_amount, None);
    }
}
