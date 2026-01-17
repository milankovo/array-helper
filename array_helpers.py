"""
IDA Pro plugin to simplify array resizing with keyboard shortcuts.

Author: Milankovo
License: MIT
"""

import logging
import idaapi

logger = logging.getLogger("array_helper")
logger.setLevel(logging.INFO)


def resize_array(ea, delta):
    flags = idaapi.get_flags(ea)
    if idaapi.is_code(flags) or idaapi.is_tail(flags) or idaapi.is_align(flags):
        return False

    if idaapi.is_unknown(flags):
        flags = idaapi.FF_BYTE

    if idaapi.is_struct(flags):
        ti = idaapi.opinfo_t()
        assert idaapi.get_opinfo(ti, ea, 0, flags), "get_opinfo() failed"
        itemsize = idaapi.get_data_elsize(ea, flags, ti)
        whole_size = idaapi.get_item_size(ea)
        assert whole_size % itemsize == 0
        itemsize = whole_size + itemsize * delta
        tid = ti.tid
    else:
        itemsize = idaapi.get_item_size(ea) + delta
        tid = idaapi.BADADDR
    if itemsize <= 0:
        logger.error("Invalid array size")
        return False

    return idaapi.create_data(ea, flags, itemsize, tid)


class resize_action_handler_t(idaapi.action_handler_t):
    def __init__(self, delta):
        idaapi.action_handler_t.__init__(self)
        self.delta = delta

    # todo enable if applicable
    def update(self, ctx):
        if ctx.widget_type != idaapi.BWN_DISASM:
            return idaapi.AST_DISABLE_FOR_WIDGET

        flags = idaapi.get_flags(ctx.cur_ea)
        if idaapi.is_code(flags) or idaapi.is_tail(flags) or idaapi.is_align(flags):
            return idaapi.AST_DISABLE
        return idaapi.AST_ENABLE

    def activate(self, ctx):
        return resize_array(ctx.cur_ea, self.delta)


class ArrayHelper(idaapi.plugin_t):
    flags = idaapi.PLUGIN_FIX | idaapi.PLUGIN_HIDE
    comment = ""
    help = ""
    wanted_name = "array_helper"
    wanted_hotkey = ""

    actions = [
        idaapi.action_desc_t(
            "arrayhelper:incsize",
            "inc array cnt",
            resize_action_handler_t(+1),
            "Numpad+",
        ),
        idaapi.action_desc_t(
            "arrayhelper:decsize",
            "dec array cnt",
            resize_action_handler_t(-1),
            "Numpad-",
        ),
        idaapi.action_desc_t(
            "arrayhelper:incsize_10",
            "inc array cnt by 10",
            resize_action_handler_t(+10),
            "Shift-Numpad+",
        ),
        idaapi.action_desc_t(
            "arrayhelper:decsize_10",
            "dec array cnt by 10",
            resize_action_handler_t(-10),
            "shift-Numpad-",
        ),
    ]

    def init(self):
        addon = idaapi.addon_info_t()
        addon.id = "milankovo.array_helper"
        addon.name = "Array Helper"
        addon.producer = "Milankovo"
        addon.url = "https://github.com/milankovo/array-helper"
        addon.version = "1.0.0"
        idaapi.register_addon(addon)
        for a in self.actions:
            idaapi.register_action(a)
        return idaapi.PLUGIN_KEEP

    def term(self):
        for a in self.actions:
            idaapi.unregister_action(a.name)

    def run(self, arg):
        pass


def PLUGIN_ENTRY():
    return ArrayHelper()
