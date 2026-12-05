/* Source-level guard cases drawn from the December reader audit.
 * These are extractor regressions, not a replacement for a CFG safety proof.
 */
void (*audit_hook)(void);

void audit_guarded(void)
{
    void (*fn)(void) = audit_hook;
    if (fn)
        fn();
}

void audit_unguarded(void)
{
    audit_hook();
}

struct audit_ops { void (*call)(void); };
struct audit_ops audit_empty_ops;
struct audit_ops *audit_ops_ptr = &audit_empty_ops;

void audit_outer_only(void)
{
    struct audit_ops *ops = audit_ops_ptr;
    if (ops)
        ops->call(); /* outer pointer checked; member is still NULL */
}

/* Model the iptun_encaps reader's separate table/member checks. */
void audit_both_levels(void)
{
    struct audit_ops *ops = audit_ops_ptr;
    if (ops && ops->call)
        ops->call();
}
