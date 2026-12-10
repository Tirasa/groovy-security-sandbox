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

import static org.junit.jupiter.api.Assertions.assertEquals;

import groovy.lang.GroovyShell;
import org.codehaus.groovy.control.CompilerConfiguration;
import org.jenkinsci.plugins.scriptsecurity.sandbox.whitelists.PermitAllWhitelist;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.kohsuke.groovy.sandbox.SandboxTransformer;

class Groovy6OperatorSupportTest {

    private SandboxInterceptor interceptor;

    @BeforeEach
    void setUp() {
        interceptor = new SandboxInterceptor(new PermitAllWhitelist());
        interceptor.register();
    }

    @AfterEach
    void tearDown() {
        interceptor.unregister();
    }

    @Test
    void testRemainderOperator() {
        assertEquals(1, evaluate("return 7 % 2"));
        assertEquals(1, evaluate("def a = 7\na %= 2\nreturn a"));
        assertEquals("2,4", evaluate("return [1, 2, 3, 4].findAll { it % 2 == 0 }.join(',')"));
    }

    @Test
    void testIdentityOperators() {
        assertEquals(Boolean.TRUE, evaluate("def a = [1]\ndef b = a\nreturn a === b"));
        assertEquals(Boolean.FALSE, evaluate("return [1] === [1]"));
        assertEquals(Boolean.TRUE, evaluate("def a = [1]\nreturn a !== [1]"));
    }

    private Object evaluate(final String script) {
        CompilerConfiguration configuration = new CompilerConfiguration();
        configuration.addCompilationCustomizers(new SandboxTransformer());
        return new GroovyShell(getClass().getClassLoader(), configuration).evaluate(script);
    }
}
