// Export read-only navigation data for one imported program.
//@category Maintenance

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

import java.io.BufferedWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

/** Export function boundaries, defined strings, incoming references and optional C views. */
public class ExportIotPatchIndex extends GhidraScript {
    private static final int MAX_REFS = 128;
    private static final int FUNCTION_TIMEOUT = 15;

    private static String quote(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch == '"' || ch == '\\') {
                out.append('\\').append(ch);
            } else if (ch < 32 || Character.isSurrogate(ch)) {
                out.append(String.format("\\u%04x", (int) ch));
            } else {
                out.append(ch);
            }
        }
        return out.append('"').toString();
    }

    private static String hex(long address) {
        return "0x" + Long.toHexString(address);
    }

    private static String addressFields(String key, long address) {
        return quote(key) + ":" + Long.toUnsignedString(address)
            + "," + quote(key + "_hex") + ":" + quote(hex(address));
    }

    private static String entries(Set<Function> functions) {
        return functions.stream().filter(f -> !f.isExternal())
            .map(f -> f.getEntryPoint().getOffset()).sorted(Long::compareUnsigned)
            .map(Long::toUnsignedString).collect(Collectors.joining(",", "[", "]"));
    }

    private boolean writeView(DecompInterface decompiler, Function function, Path file,
                              long deadline) throws Exception {
        long remaining = TimeUnit.NANOSECONDS.toSeconds(deadline - System.nanoTime());
        if (remaining <= 0 || function.isExternal() || function.isThunk()
                || function.getBody().getNumAddresses() < 16) {
            return false;
        }
        int timeout = (int) Math.min(FUNCTION_TIMEOUT, remaining);
        DecompileResults result = decompiler.decompileFunction(function, timeout, monitor);
        if (result == null || !result.decompileCompleted() || result.getDecompiledFunction() == null) {
            return false;
        }
        Files.writeString(file, result.getDecompiledFunction().getC());
        return true;
    }

    private void writeFunctions(BufferedWriter out, Path views, int budget) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(budget);
        DecompInterface decompiler = new DecompInterface();
        try {
            boolean ready = budget > 0 && decompiler.openProgram(currentProgram);
            boolean first = true;
            // Forward iteration visits internal functions in entry-point order.
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                monitor.checkCancelled();
                long entry = f.getEntryPoint().getOffset();
                long end = f.getBody().getMaxAddress().getOffset() + 1;
                boolean saved = ready && writeView(decompiler, f, views.resolve(hex(entry) + ".c"), deadline);
                if (!first) {
                    out.write(",");
                }
                first = false;
                out.write("{" + addressFields("entry", entry) + "," + addressFields("end", end)
                    + ",\"size\":" + f.getBody().getNumAddresses() + ",\"name\":" + quote(f.getName())
                    + ",\"is_thunk\":" + f.isThunk() + ",\"has_decompiled\":" + saved
                    + ",\"callers\":" + entries(f.getCallingFunctions(monitor))
                    + ",\"callees\":" + entries(f.getCalledFunctions(monitor)) + "}");
            }
        } finally {
            decompiler.dispose();
        }
    }

    private void writeStrings(BufferedWriter out) throws Exception {
        boolean first = true;
        for (Data data : currentProgram.getListing().getDefinedData(true)) {
            monitor.checkCancelled();
            if (!data.hasStringValue()) {
                continue;
            }
            Object raw = data.getValue();
            if (!(raw instanceof String)) {
                continue;
            }
            String value = (String) raw;
            if (value.codePointCount(0, value.length()) > 512) {
                value = value.substring(0, value.offsetByCodePoints(0, 512));
            }
            if (!first) {
                out.write(",");
            }
            first = false;
            out.write("{" + addressFields("vaddr", data.getAddress().getOffset())
                + ",\"length\":" + data.getLength() + ",\"value\":" + quote(value) + "}");
        }
    }

    private void writeReferences(BufferedWriter out) throws Exception {
        ReferenceManager refs = currentProgram.getReferenceManager();
        boolean first = true;
        for (Address target : refs.getReferenceDestinationIterator(currentProgram.getMemory(), true)) {
            monitor.checkCancelled();
            if (!first) {
                out.write(",");
            }
            first = false;
            out.write(quote(hex(target.getOffset())) + ":[");
            ReferenceIterator incoming = refs.getReferencesTo(target);
            for (int i = 0; i < MAX_REFS && incoming.hasNext(); i++) {
                Reference ref = incoming.next();
                Address from = ref.getFromAddress();
                Function owner = currentProgram.getFunctionManager().getFunctionContaining(from);
                if (i > 0) {
                    out.write(",");
                }
                out.write("{" + addressFields("from", from.getOffset())
                    + ",\"type\":" + quote(ref.getReferenceType().toString()) + ",");
                if (owner == null) {
                    out.write("\"func_entry\":null,\"func_entry_hex\":null,\"func_name\":null}");
                } else {
                    out.write(addressFields("func_entry", owner.getEntryPoint().getOffset())
                        + ",\"func_name\":" + quote(owner.getName()) + "}");
                }
            }
            out.write("]");
        }
    }

    /** Accept the staging directory, binary SHA-256 and optional decompilation budget in seconds. */
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Path dir = Path.of(args[0]);
        String importedDigest = currentProgram.getExecutableSHA256();
        if (importedDigest != null && !importedDigest.equalsIgnoreCase(args[1])) {
            throw new IllegalArgumentException("Imported program SHA-256 mismatch");
        }
        int budget = args.length > 2 ? Integer.parseInt(args[2]) : 120;
        Path views = Files.createDirectories(dir.resolve("decompiled"));
        Path partial = dir.resolve("index.json.partial");
        try (BufferedWriter out = Files.newBufferedWriter(partial)) {
            out.write("{\"schema\":\"ghidra-index-v1\",\"binary_sha256\":" + quote(args[1])
                + ",\"program_name\":" + quote(currentProgram.getName())
                + ",\"language_id\":" + quote(currentProgram.getLanguageID().toString())
                + ",\"functions\":[");
            writeFunctions(out, views, budget);
            out.write("],\"strings\":[");
            writeStrings(out);
            out.write("],\"xrefs\":{");
            writeReferences(out);
            out.write("}}");
        }
        Files.move(partial, dir.resolve("index.json"));
    }
}
