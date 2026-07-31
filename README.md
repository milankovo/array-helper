# Array Helper

A lightweight IDA Pro plugin that creates and resizes arrays with convenient keyboard shortcuts, in the disassembly, the stack frame, and the Local Types views.

## Features

- **Array to Next Boundary** (8): Create an array reaching as far as IDA considers reasonable, without the dialog. This is what pressing `*` and accepting the offered maximum does, so a long run of `db ?` collapses to a single `db 80h dup(?)` line in one keystroke.
- **Increment Array Size** (Numpad+): Increase the size of an array by one element
- **Decrement Array Size** (Numpad−): Decrease the size of an array by one element
- **Increment by 10** (Shift+Numpad+): Increase the size of an array by 10 elements
- **Decrement by 10** (Shift+Numpad−): Decrease the size of an array by 10 elements

All commands are also available under `Array` in the right-click menu.

## Usage

1. Put the cursor on an item, a stack frame slot, or a structure member.
2. Use the keyboard shortcuts listed above to create or resize the array.
3. The plugin validates the operation and resizes the array accordingly.

In the disassembly view the extent comes from `calc_max_item_end()`, which stops at the first fixup, at a change in initialization, at the first named location and at the first referenced location, and never leaves the current segment. Selecting a range first uses that range instead.

In the stack frame and Local Types views an array grows through padding but stops at the next real member, so it never overwrites an existing field. In a stack frame this also keeps the saved registers and the return address intact, since those are ordinary members. Placing the cursor on padding creates a new member; placing it on an existing one changes its element count, and dropping that count to one turns the member back into a plain scalar.

## Notes on the `8` shortcut

`8` is used rather than `*` because `*` remains bound to IDA's own array dialog, which is still the way to enter a custom element count. On keyboard layouts where a digit requires Shift (Czech, for example), the layout consumes the modifier, so IDA sees the physical Shift+8 as a plain `8` and the shortcut lands on the same key as the asterisk. The shortcut is only active in the three supported views, so `8` remains free everywhere else.

## Requirements

- IDA Pro 9.0 or later
- Python 3.x

## Supported Platforms

- Windows (x86-64)
- Linux (x86-64)
- macOS (Intel and Apple Silicon)

## License

MIT
