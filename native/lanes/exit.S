@ Exit numbers. EXIT in lanes.c, at 0x2e3a4 (Thumb), after CODE. Two calls in the library go through here instead,
@ and the end of its loop over the message handlers.

@ iAP2ControlRouteStartGuidanceUpdate's call of iAP2SessionPacketMakePacketUsingParamListNew(.., [sp] msg, list, count, name, get)
@ The request's list has the component ids (0), a name of the library's own (3, never sent), SourceName (1) and
@ SourceSupportsRouteGuidance (2); projection.ev-routing's has two more, 4 and 5. It gets a copy with SourceName
@ and SourceSupportsRouteGuidance one row up, over the name, and SupportsExitInfo (3, no value) after them. A longer list than
@ that goes out as it is.
send:   ldr.w   ip, [sp, #8]            @ the count
        cmp.w   ip, #6
        bhi.w   MAKE
        push    {r4, r5, r6, r7, lr}
        sub     sp, #164                @ 5 arguments, 6 rows of 24 bytes
        mov     r4, r0
        mov     r5, r1
        mov     r6, r2
        mov     r7, r3
        ldr     r0, [sp, #188]          @ the list
        add     r1, sp, #20
        movs    r2, #24                 @ all rows
        mul     r2, ip, r2
s0:     subs    r2, #4
        ldr     r3, [r0, r2]
        str     r3, [r1, r2]
        bne     s0
        adds    r0, #48                 @ rows 2 and 3, to 1 and 2
        adds    r1, #24
        movs    r2, #48
s1:     subs    r2, #4
        ldr     r3, [r0, r2]
        str     r3, [r1, r2]
        bne     s1
        adds    r1, #48                 @ row 3
        movs    r2, #24
        movs    r3, #0
s2:     subs    r2, #4
        str     r3, [r1, r2]
        bne     s2
        movs    r3, #1                  @ in use
        strh    r3, [r1]
        movs    r3, #3                  @ SupportsExitInfo
        strh    r3, [r1, #2]
        movs    r3, #12                 @ no value
        str     r3, [r1, #4]
        ldr     r0, [sp, #184]
        str     r0, [sp]
        add     r0, sp, #20
        str     r0, [sp, #4]
        ldr     r0, [sp, #192]
        str     r0, [sp, #8]
        ldr     r0, [sp, #196]
        str     r0, [sp, #12]
        ldr     r0, [sp, #200]
        str     r0, [sp, #16]
        mov     r0, r4
        mov     r1, r5
        mov     r2, r6
        mov     r3, r7
        bl      MAKE
        add     sp, #164
        pop     {r4, r5, r6, r7, pc}

@ iAP2ControlRouteGuidanceManeuverUpdate's call of iAP2SessionPacketParseParamListNew(list, 13, data, len, [sp] ctx, name,
@ get, 1, 0): a copy of the list with a 14th row, ExitInfo (13, a string).
recv:   push    {r4, r5, r6, r7, lr}
        sub     sp, #356                @ 5 arguments, 14 rows
        mov     r6, r2
        mov     r7, r3
        add     r1, sp, #20
        movw    r2, #312
r0_:    subs    r2, #4
        ldr     r3, [r0, r2]
        str     r3, [r1, r2]
        bne     r0_
        add.w   r1, r1, #312
        movs    r2, #24
        movs    r3, #0
r1_:    subs    r2, #4
        str     r3, [r1, r2]
        bne     r1_
        movs    r3, #13                 @ ExitInfo
        strh    r3, [r1, #2]
        movs    r3, #10                 @ a string
        str     r3, [r1, #4]
        ldr     r0, [sp, #376]
        str     r0, [sp]
        ldr     r0, [sp, #380]
        str     r0, [sp, #4]
        adr     r0, get
        adds    r0, #1
        str     r0, [sp, #8]
        ldr     r0, [sp, #388]
        str     r0, [sp, #12]
        ldr     r0, [sp, #392]
        str     r0, [sp, #16]
        add     r0, sp, #20
        movs    r1, #14
        mov     r2, r6
        mov     r3, r7
        bl      PARSE
        add     sp, #356
        pop     {r4, r5, r6, r7, pc}
        .balign 4
@ Where a value goes while it is parsed: ExitInfo uses the place of the distance's text (6), which is passed on by then.
get:    cmp     r0, #13
        it      eq
        moveq   r0, #6
        b.w     GETP

@ iAP2ControlSessionHandleMsg, after each handler that is not the message's: r6 the next one's index, r2 the message.
@ The lanes' own row has the maneuver message's number, 0x5202, so the loop never gets to it. projection.ev-routing makes that
@ row its own (0x4300), so it stays as it is, and the lanes' handler is called here once the loop has found nothing.
hook:   cmp     r6, #45
        bne.w   NEXT
        movw    ip, #0x5204             @ LaneGuidanceInformation
        cmp     r2, ip
        bne.w   UNKNOWN
        mov     r0, r5                  @ as the loop calls a handler: link, session, data, length
        mov     r1, r9
        mov     r2, r7
        mov     r3, r4
        bl      LANES
        b.w     HANDLED
