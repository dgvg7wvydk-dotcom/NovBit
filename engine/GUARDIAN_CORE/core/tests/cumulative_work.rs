
const MIN_WORK_BITS: u32 = 1;
const MAX_WORK_BITS: u32 = 16;

fn block_work(bits: u32)
    -> Result<u128, &'static str>
{
    if !(MIN_WORK_BITS..=MAX_WORK_BITS).contains(&bits) {
        return Err("Invalid difficulty");
    }

    1u128.checked_shl(bits)
        .ok_or("Work overflow")
}

fn cumulative_work(bits: &[u32])
    -> Result<u128, &'static str>
{
    let mut total = 0u128;

    for difficulty in bits {
        total = total.checked_add(
            block_work(*difficulty)?
        ).ok_or("Cumulative work overflow")?;
    }

    Ok(total)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Branch {
    checkpoint: [u8; 32],
    difficulties: Vec<u32>,
    validated: bool,
}

impl Branch {

    fn work(&self) -> Result<u128, &'static str> {

        if !self.validated {
            return Err("Unvalidated branch");
        }

        cumulative_work(&self.difficulties)
    }
}

fn choose_branch(
    current: &mut Branch,
    candidate: &Branch
) -> Result<bool, &'static str> {

    if current.checkpoint != candidate.checkpoint {
        return Err("Incompatible checkpoint");
    }

    let current_work = current.work()?;
    let candidate_work = candidate.work()?;

    if candidate_work > current_work {
        *current = candidate.clone();
        Ok(true)
    } else {
        Ok(false)
    }
}

fn branch(bits: Vec<u32>) -> Branch {
    Branch {
        checkpoint: [93; 32],
        difficulties: bits,
        validated: true,
    }
}

#[test]
fn work_one_bit() {
    assert_eq!(block_work(1), Ok(2));
}

#[test]
fn work_eight_bits() {
    assert_eq!(block_work(8), Ok(256));
}

#[test]
fn work_nine_bits() {
    assert_eq!(block_work(9), Ok(512));
}

#[test]
fn work_maximum_test_bits() {
    assert_eq!(block_work(16), Ok(65536));
}

#[test]
fn work_zero_bits_rejected() {
    assert!(block_work(0).is_err());
}

#[test]
fn work_excessive_bits_rejected() {
    assert!(block_work(17).is_err());
    assert!(block_work(256).is_err());
}

#[test]
fn work_extreme_bits_rejected() {
    assert!(block_work(u32::MAX).is_err());
}

#[test]
fn work_empty_branch() {
    assert_eq!(cumulative_work(&[]), Ok(0));
}

#[test]
fn work_single_block() {
    assert_eq!(cumulative_work(&[8]), Ok(256));
}

#[test]
fn work_three_blocks() {
    assert_eq!(
        cumulative_work(&[8, 8, 8]),
        Ok(768)
    );
}

#[test]
fn work_variable_difficulty() {
    assert_eq!(
        cumulative_work(&[8, 9, 10]),
        Ok(1792)
    );
}

#[test]
fn work_invalid_block_inside_branch() {
    assert!(cumulative_work(&[8, 0, 9]).is_err());
}

#[test]
fn work_large_branch() {
    let bits = vec![16; 100_000];

    assert_eq!(
        cumulative_work(&bits),
        Ok(6_553_600_000)
    );
}

#[test]
fn work_shorter_stronger_branch() {
    let mut current = branch(vec![8, 8, 8]);
    let candidate = branch(vec![9, 9]);

    assert_eq!(
        choose_branch(&mut current, &candidate),
        Ok(true)
    );

    assert_eq!(current, candidate);
}

#[test]
fn work_longer_weaker_branch() {
    let mut current = branch(vec![9, 9]);
    let candidate = branch(vec![8, 8, 8]);

    let before = current.clone();

    assert_eq!(
        choose_branch(&mut current, &candidate),
        Ok(false)
    );

    assert_eq!(current, before);
}

#[test]
fn work_longer_stronger_branch() {
    let mut current = branch(vec![8, 8]);
    let candidate = branch(vec![8, 8, 8]);

    assert_eq!(
        choose_branch(&mut current, &candidate),
        Ok(true)
    );
}

#[test]
fn work_equal_work_keeps_current() {
    let mut current = branch(vec![9]);
    let candidate = branch(vec![8, 8]);

    let before = current.clone();

    assert_eq!(
        choose_branch(&mut current, &candidate),
        Ok(false)
    );

    assert_eq!(current, before);
}

#[test]
fn work_identical_branch() {
    let mut current = branch(vec![8, 9]);
    let candidate = current.clone();

    assert_eq!(
        choose_branch(&mut current, &candidate),
        Ok(false)
    );
}

#[test]
fn work_invalid_checkpoint() {
    let mut current = branch(vec![8]);
    let mut candidate = branch(vec![16]);

    candidate.checkpoint = [99; 32];

    assert!(choose_branch(
        &mut current, &candidate
    ).is_err());
}

#[test]
fn work_unvalidated_branch_rejected() {
    let mut current = branch(vec![8]);
    let mut candidate = branch(vec![16]);

    candidate.validated = false;

    assert!(choose_branch(
        &mut current, &candidate
    ).is_err());
}

#[test]
fn work_invalid_difficulty_rejected() {
    let mut current = branch(vec![8]);
    let candidate = branch(vec![8, 17]);

    assert!(choose_branch(
        &mut current, &candidate
    ).is_err());
}

#[test]
fn work_atomic_rejection() {
    let mut current = branch(vec![8, 8]);
    let candidate = branch(vec![0, 16]);

    let before = current.clone();

    assert!(choose_branch(
        &mut current, &candidate
    ).is_err());

    assert_eq!(current, before);
}

#[test]
fn work_empty_candidate_rejected() {
    let mut current = branch(vec![8]);
    let candidate = branch(vec![]);

    assert_eq!(
        choose_branch(&mut current, &candidate),
        Ok(false)
    );
}

#[test]
fn work_empty_current_replaced() {
    let mut current = branch(vec![]);
    let candidate = branch(vec![8]);

    assert_eq!(
        choose_branch(&mut current, &candidate),
        Ok(true)
    );
}

#[test]
fn work_multiple_competing_branches() {
    let mut current = branch(vec![8]);

    let candidates = [
        branch(vec![8, 8]),
        branch(vec![10]),
        branch(vec![9]),
        branch(vec![10, 10]),
    ];

    for candidate in &candidates {
        choose_branch(
            &mut current, candidate
        ).unwrap();
    }

    assert_eq!(current.work(), Ok(2048));
}

#[test]
fn work_invalid_current_rejected() {
    let mut current = branch(vec![0]);
    let candidate = branch(vec![8]);

    assert!(choose_branch(
        &mut current, &candidate
    ).is_err());
}

#[test]
fn work_report() {
    let mut current = branch(vec![8, 8, 8]);
    let candidate = branch(vec![9, 9]);

    println!("Branch A blocks: 3");
    println!("Branch A work: {}", current.work().unwrap());

    println!("Branch B blocks: 2");
    println!("Branch B work: {}", candidate.work().unwrap());

    assert!(choose_branch(
        &mut current, &candidate
    ).unwrap());

    println!("Selected branch work: {}", current.work().unwrap());
    println!("Highest valid cumulative work selected");
}

