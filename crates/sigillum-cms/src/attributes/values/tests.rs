use sigillum_pki::ErrorKind;

use super::{high_tag_number, next, walk};

/// The kind of the refusal of `next` on `input`, or the tag, the contents
/// and the rest when it reads a value.
fn read(input: &[u8]) -> Result<(u8, Vec<u8>, Vec<u8>), ErrorKind> {
    let mut rest = input;
    let value = next(&mut rest).map_err(|e| e.kind())?;
    Ok((value.tag, value.contents.to_vec(), rest.to_vec()))
}

#[test]
fn next_reads_a_value_and_leaves_the_rest() {
    assert_eq!(
        read(&[0x04, 0x01, 0xAB, 0x05, 0x00]),
        Ok((0x04, vec![0xAB], vec![0x05, 0x00]))
    );
    let long = [&[0x04, 0x81, 0x80][..], &[0; 0x80]].concat();
    assert_eq!(read(&long).map(|(_, c, _)| c.len()), Ok(0x80));
    assert_eq!(
        read(&[0x1F, 0x1F, 0x01, 0x41]),
        Ok((0x1F, vec![0x41], vec![]))
    );
}

#[test]
fn next_refuses_what_is_not_der() {
    for input in [
        // An empty input.
        &[][..],
        // A tag without a length.
        &[0x04],
        // A tag number in the high form that ends with the input.
        &[0x1F],
        &[0x1F, 0x81],
        // Subsequent tag octets with no length after them.
        &[0x1F, 0x1F],
        // More than four subsequent tag octets.
        &[0x1F, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00],
        // A first subsequent tag octet of 0x80.
        &[0x1F, 0x80, 0x3F, 0x00],
        // A tag number below 31 in the high form.
        &[0x1F, 0x1E, 0x00],
        // The indefinite form.
        &[0x30, 0x80, 0x00, 0x00],
        // More than four octets of length.
        &[0x04, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00],
        // Length octets that end with the input.
        &[0x04, 0x82, 0x01],
        // A leading zero octet of length.
        &[0x04, 0x82, 0x00, 0x81],
        // The long form below 0x80.
        &[0x04, 0x81, 0x01, 0x00],
        // A length past the input.
        &[0x04, 0x02, 0x00],
        &[0x04, 0x84, 0x7F, 0xFF, 0xFF, 0xFF],
    ] {
        assert_eq!(read(input), Err(ErrorKind::Malformed), "{input:02X?}");
    }
}

#[test]
fn high_tag_numbers_take_the_fewest_octets() {
    assert_eq!(high_tag_number(&[0x1F, 0x00]).ok(), Some(&[0x00][..]));
    assert_eq!(high_tag_number(&[0x81, 0x00, 0x05]).ok(), Some(&[0x05][..]));
    assert_eq!(
        high_tag_number(&[0x8F, 0xFF, 0xFF, 0x7F]).ok(),
        Some(&[][..])
    );
    for input in [
        &[][..],
        &[0x80, 0x3F],
        &[0x1E],
        &[0x00],
        &[0x81],
        &[0x81, 0x81, 0x81, 0x81, 0x01],
    ] {
        assert_eq!(
            high_tag_number(input).map_err(|e| e.kind()).err(),
            Some(ErrorKind::Malformed),
            "{input:02X?}"
        );
    }
}

#[test]
fn walk_reads_every_depth() {
    assert!(walk(&[]).is_ok());
    assert!(walk(&[0x30, 0x05, 0x31, 0x03, 0x04, 0x01, 0x00, 0x05, 0x00]).is_ok());
    // A primitive value is not read inside.
    assert!(walk(&[0x04, 0x03, 0x04, 0x81, 0x01]).is_ok());
    for input in [
        // A long form length two levels down.
        &[0x30, 0x06, 0x31, 0x04, 0x04, 0x81, 0x01, 0x00][..],
        // A length past its parent.
        &[0x30, 0x02, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00],
        // A truncated value after a valid one.
        &[0x05, 0x00, 0x04],
        // A first subsequent tag octet of 0x80, one level down.
        &[0x30, 0x03, 0x1F, 0x80, 0x3F],
    ] {
        assert_eq!(
            walk(input).map_err(|e| e.kind()).err(),
            Some(ErrorKind::Malformed),
            "{input:02X?}"
        );
    }
}
