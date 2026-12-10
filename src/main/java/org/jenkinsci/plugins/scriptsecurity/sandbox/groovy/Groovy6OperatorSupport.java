/*
 * Copyright 2025 Tirasa
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package org.jenkinsci.plugins.scriptsecurity.sandbox.groovy;

import java.lang.reflect.Field;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.codehaus.groovy.syntax.Types;
import org.kohsuke.groovy.sandbox.GroovyInterceptor;

/**
 * Completes the operator mappings of the bundled groovy-sandbox for the operators introduced by
 * Groovy 6.
 * <p>
 * Groovy 6 uses dedicated {@link Types} constants for the remainder operator and for identity
 * comparisons, which the {@code Ops} class of the bundled groovy-sandbox does not know yet. Without
 * these mappings, sandboxed scripts using {@code %}, {@code %=}, {@code ===} or {@code !==} fail
 * with an {@link IllegalArgumentException} before reaching the whitelist.
 * </p>
 */
final class Groovy6OperatorSupport {

    private static final Logger LOG = Logger.getLogger(Groovy6OperatorSupport.class.getName());

    private static final String OPS_CLASS = "org.kohsuke.groovy.sandbox.impl.Ops";

    private static final String BINARY_OPERATOR_METHODS = "binaryOperatorMethods";

    private static final String COMPOUND_ASSIGNMENT_TO_BINARY_OPERATOR = "compoundAssignmentToBinaryOperator";

    private static boolean INSTALLED;

    private Groovy6OperatorSupport() {
    }

    /**
     * Adds the missing operator mappings, unless they have already been added.
     * <p>
     * The method is idempotent and degrades gracefully when the bundled groovy-sandbox changes its
     * internals: failing to patch the mappings never prevents the sandbox from being used.
     * </p>
     */
    static synchronized void install() {
        if (INSTALLED) {
            return;
        }
        INSTALLED = true;

        ClassLoader loader = GroovyInterceptor.class.getClassLoader();

        Map<Integer, String> binaryOperatorMethods = map(loader, BINARY_OPERATOR_METHODS);
        if (binaryOperatorMethods != null) {
            add(binaryOperatorMethods, Types.REMAINDER, "mod");
            add(binaryOperatorMethods, Types.COMPARE_IDENTICAL, "compareIdentical");
            add(binaryOperatorMethods, Types.COMPARE_NOT_IDENTICAL, "compareNotIdentical");
        }

        Map<Integer, Integer> compoundAssignmentToBinaryOperator = map(loader, COMPOUND_ASSIGNMENT_TO_BINARY_OPERATOR);
        if (compoundAssignmentToBinaryOperator != null) {
            add(compoundAssignmentToBinaryOperator, Types.REMAINDER_EQUAL, Types.REMAINDER);
        }
    }

    private static <K, V> void add(final Map<K, V> mappings, final K type, final V value) {
        if (mappings.containsKey(type)) {
            return;
        }
        try {
            mappings.put(type, value);
        } catch (RuntimeException e) {
            // A newer groovy-sandbox version may expose immutable mappings.
            LOG.log(Level.WARNING, "Unable to register Groovy sandbox operator mapping for " + type, e);
        }
    }

    /**
     * Returns one of the private mapping tables of the {@code Ops} class of the bundled
     * groovy-sandbox.
     *
     * @param loader the class loader which loaded the bundled groovy-sandbox
     * @param name the name of the field holding the table
     * @param <K> the key type of the table
     * @param <V> the value type of the table
     * @return the table, or {@code null} when it cannot be accessed
     */
    @SuppressWarnings("unchecked")
    private static <K, V> Map<K, V> map(final ClassLoader loader, final String name) {
        try {
            Class<?> ops = Class.forName(OPS_CLASS, true, loader);
            Field field = ops.getDeclaredField(name);
            field.setAccessible(true);
            return (Map<K, V>) field.get(null);
        } catch (ReflectiveOperationException | LinkageError | RuntimeException e) {
            // A newer groovy-sandbox version may not need (or expose) these tables any more.
            LOG.log(Level.WARNING, "Unable to access Groovy sandbox operator mappings " + name, e);
            return null;
        }
    }
}
