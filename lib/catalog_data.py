"""Catalog metadata and SHA-256 pins for model files.

Ollama pins are the model-layer digest from the library manifest (the GGUF
blob). vLLM and Hugging Face pins are the safetensors LFS oids at the recorded
revision. A later signed feed can replace this table; the schema lives in
``lib.models``.
"""

from __future__ import annotations

# Checked against the public registries on 2026-11-21.
FILE_PINS: dict[str, tuple[tuple[str, str], ...]] = {
    "qwen2.5:0.5b": (
        ("ollama-model", "c5396e06af294bd101b30dce59131a76d2b773e76950acc870eda801d3ab0515"),
        ("ollama-system", "66b9ea09bd5b7099cbb4fc820f31b575c0366fa439b08245566692c6784e281e"),
        ("ollama-template", "eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175"),
        ("model.safetensors", "c50d807b7bed7ff314308972e0f4bcf4e5a70bc60ad88fc7df53940831ed0c1b"),
    ),
    "qwen2.5:1.5b": (
        ("ollama-model", "183715c435899236895da3869489cc30ac241476b4971a20285b1a462818a5b4"),
        ("ollama-system", "66b9ea09bd5b7099cbb4fc820f31b575c0366fa439b08245566692c6784e281e"),
        ("ollama-template", "eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175"),
        ("model.safetensors", "5b29ed6f80e422c3ae7d40dc76fd8983501bbd7489cf84a72a5c5fe20bcf2813"),
    ),
    "qwen2.5:3b": (
        ("ollama-model", "5ee4f07cdb9beadbbb293e85803c569b01bd37ed059d2715faa7bb405f31caa6"),
        ("ollama-system", "66b9ea09bd5b7099cbb4fc820f31b575c0366fa439b08245566692c6784e281e"),
        ("ollama-template", "eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175"),
        ("model.safetensors", "ff45904d41a1fe1ee1d3678d8b04e65d6270d04c05ab38ed3f68d41f121ed6d2"),
    ),
    "qwen2.5:7b": (
        ("ollama-model", "2bada8a7450677000f678be90653b85d364de7db25eb5ea54136ada5f3933730"),
        ("ollama-system", "66b9ea09bd5b7099cbb4fc820f31b575c0366fa439b08245566692c6784e281e"),
        ("ollama-template", "eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175"),
        ("model-00001-of-00002.safetensors", "4ad6e70f93823a9228931615e04b5e9293854c236fb4bd5f85e27f3b600605ad"),
        ("model-00002-of-00002.safetensors", "920a8cc9d3c81668f18014a69bb041ab8bab22a31640a713f90f5e7580e2f126"),
    ),
    "qwen2.5:14b": (
        ("ollama-model", "2049f5674b1e92b4464e5729975c9689fcfbf0b0e4443ccf10b5339f370f9a54"),
        ("ollama-system", "66b9ea09bd5b7099cbb4fc820f31b575c0366fa439b08245566692c6784e281e"),
        ("ollama-template", "eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175"),
        ("model-00001-of-00003.safetensors", "4e874dc3b1febb5b22fe74a8793066ae430d90cdbc51765d0a4eb44a82a1fbbd"),
        ("model-00002-of-00003.safetensors", "b3b25da74cc854cdc726956f8152f1dda8519c7bb7d4724ac12c1312463e61c8"),
        ("model-00003-of-00003.safetensors", "25b97bf28033ed4560387293ce76bd3dc55a22882fea005a10c137b6478dae85"),
    ),
    "qwen2.5:32b": (
        ("ollama-model", "eabc98a9bcbfce7fd70f3e07de599f8fda98120fefed5881934161ede8bd1a41"),
        ("ollama-system", "66b9ea09bd5b7099cbb4fc820f31b575c0366fa439b08245566692c6784e281e"),
        ("ollama-template", "eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175"),
        ("model-00001-of-00005.safetensors", "548f5c7078e297088c74bec4443bfe9e3b4183ee7457f328107c37a5eb861ea1"),
        ("model-00002-of-00005.safetensors", "735d1b5aa8ef01420f2079b355d84cfa7a4b37571d44715276b3b903c06d65d8"),
        ("model-00003-of-00005.safetensors", "f158db037c405677ea6ca21a5cb67a800ddc256217c722c0dee0eb31f3f75fb8"),
        ("model-00004-of-00005.safetensors", "ece82d2cd5ecc9691572aae55cf2d66fa52edd2c199d5a6dccb8182145bae59c"),
        ("model-00005-of-00005.safetensors", "1af3bf12ce80cf2f85bacb57a7d2fd584712a945f481cf394f0c7b17983269e5"),
    ),
    "qwen2.5:72b": (
        ("ollama-model", "6e7fdda508e91cb0f63de5c15ff79ac63a1584ccafd751c07ca12b7f442101b8"),
        ("ollama-system", "66b9ea09bd5b7099cbb4fc820f31b575c0366fa439b08245566692c6784e281e"),
        ("ollama-template", "eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175"),
        ("model-00001-of-00011.safetensors", "47cb07b3cd9482c061593dfd9fe5dcb9986344c076bd6d5b5b9436323b391104"),
        ("model-00002-of-00011.safetensors", "89bba5ff22433e54e697858dd0edf88bcb78f9511d8097d75b88b8ff3a3c86be"),
        ("model-00003-of-00011.safetensors", "12f6e3484f0b760e198317a4df68624c55d59648862f51d4870f4a0c001c19f2"),
        ("model-00004-of-00011.safetensors", "5ee3331d76f6b23f19938925e158b68be6f27251fa53deda340ef81454aa9480"),
        ("model-00005-of-00011.safetensors", "416afa6570885372212313d55ba71d94cc2577df9a0297941fb25d8745cf3799"),
        ("model-00006-of-00011.safetensors", "50b65e680ad33f1d1371e7be1d82bf500b5d9f735488dc2acbe8dcda53e77b1d"),
        ("model-00007-of-00011.safetensors", "b3f6938316bdfce3e886b3d19eec49ae9fe600510e6a7301a861346c141fca4c"),
        ("model-00008-of-00011.safetensors", "20812b24fd5c1c27cf04d8169e3d629bd9d6bccb3a68a8ca88e9304d71adbacf"),
        ("model-00009-of-00011.safetensors", "2a04e8cf2754012f5964cf4a010041a675da17ddff754bf5c92fc1118546faea"),
        ("model-00010-of-00011.safetensors", "8103bf25f285e5e61c84b22a707717117ff3fee2f17bf3dbc95472af5d2183fa"),
        ("model-00011-of-00011.safetensors", "220efb428e7b47b14df2fd0e7afb1da052f6d9a1f0b5ea7beeb440dc8247f949"),
    ),
    "qwen3:8b": (
        ("ollama-model", "a3de86cd1c132c822487ededd47a324c50491393e6565cd14bafa40d0b8e686f"),
        ("ollama-template", "ae370d884f108d16e7cc8fd5259ebc5773a0afa6e078b11f4ed7e39a27e0dfc4"),
        ("ollama-params", "cff3f395ef3756ab63e58b0ad1b32bb6f802905cae1472e6a12034e4246fbbdb"),
    ),
    "llama3.1:8b": (
        ("ollama-model", "667b0c1932bc6ffc593ed1d03f895bf2dc8dc6df21db3042284a6f4416b06a29"),
        ("ollama-template", "948af2743fc78a328dcb3b0f5a31b3d75f415840fdb699e8b1235978392ecf85"),
        ("ollama-params", "56bb8bd477a519ffa694fc449c2413c6f0e1d3b1c88fa7e3c9d88d3ae49d4dcb"),
        ("model-00001-of-00002.safetensors", "e152d461dbe23f8e7606edbd1cc859a2cdc85a46766d8cb6a629eb88832c5718"),
        ("model-00002-of-00002.safetensors", "3e9a36ad418b0cd9b253f65771552d7dc05cf1abf1170b94de4b4d546aac255d"),
    ),
    "llama3.1:70b": (
        ("ollama-model", "de20d2cf2dc430b1717a8b07a9df029d651f3895dbffec4729a3902a6fe344c9"),
        ("ollama-template", "948af2743fc78a328dcb3b0f5a31b3d75f415840fdb699e8b1235978392ecf85"),
        ("ollama-params", "56bb8bd477a519ffa694fc449c2413c6f0e1d3b1c88fa7e3c9d88d3ae49d4dcb"),
        ("model-00001-of-00009.safetensors", "f1e5572d6b0bb1a5bf71cce73c069cffa03dd0d1fbe38bb2b85056e50dd76476"),
        ("model-00002-of-00009.safetensors", "91e1bccca02d6f7799e15f8428176313a470c1763e9a28cde9444c6f9228e8d0"),
        ("model-00003-of-00009.safetensors", "683afcf7c573c9daed296a0c032ea8dadf65e3545345ea6d6f5f98e969e0aafa"),
        ("model-00004-of-00009.safetensors", "e4b67a751698f7ae14cad445f0931a2f0cd43e48c9a6db25fe2c4efedfcc8964"),
        ("model-00005-of-00009.safetensors", "8cff18b15c84f52e9dccaa870d42aa29b9444c1ad9cc9a1c69a1708a88ff1ac3"),
        ("model-00006-of-00009.safetensors", "115e2ebd500b97d6ce6847cc2ebf15d8ed183ac9dce629b78aa9655ac98730e7"),
        ("model-00007-of-00009.safetensors", "0c2757078c06ea33142d490664a77dfba021cffa4b2155ba7203481f3a72e3b9"),
        ("model-00008-of-00009.safetensors", "11f968a3247058e30fe184d0817c26f9f394d2bdea744f9491e50a8d2595f9d5"),
        ("model-00009-of-00009.safetensors", "c979ddf3feae9f9074a741187a2b4746a694b749d792c6b19a7956ad3ac84de8"),
    ),
    "qwen2.5vl:7b": (
        ("ollama-model", "a99b7f834d754b88f122d865f32758ba9f0994a83f8363df2c1e71c17605a025"),
        ("ollama-template", "a242d8dfdc8f8c2b0586ee85fba70adb408fb633aba2836fe1b05f2c46631474"),
        ("ollama-system", "75357d685f238b6afd7738be9786fdafde641eb6ca9a3be7471939715a68a4de"),
        ("ollama-params", "52d2a7aa3a380c606bd1cd3d6f777a9c65a1c77c2e0cb091eed2968a5ef04dc3"),
        ("model-00001-of-00002.safetensors", "4f75e3de726546ee43620d1227d3596cd3ba0fdd19f11faeea71de578d2d1052"),
        ("model-00002-of-00002.safetensors", "dae4128bbfd2b8d489e838048edc0bbe6e31f269d9b96fa3effe11cc534b8f0c"),
    ),
    "gemma2:2b": (
        ("ollama-model", "7462734796d67c40ecec2ca98eddf970e171dbb6b370e43fd633ee75b69abe1b"),
        ("ollama-template", "e0a42594d802e5d31cdc786deb4823edb8adff66094d49de8fffe976d753e348"),
        ("ollama-params", "2490e7468436707d5156d7959cf3c6341cc46ee323084cfa3fcf30fe76e397dc"),
    ),
    "granite3.1-moe:1b": (
        # library tag granite3.1-moe:1b, registry.ollama.ai, 2026-11-21. The tag is Q8_0.
        ("ollama-model", "cd60b3e8bb445d4c05e0b0b99b1bb41e8bb77211b161e783c71931168131df80"),
        ("ollama-system", "f7b956e70ca3bbc879d4b9e612917050a76311e7c22de69d4e0fb5b816ebdbc2"),
        ("ollama-template", "f76a906816c425b37efb5d80c11318445aee26b65a0de9da500fced261131f37"),
    ),
    "granite3.3:2b": (
        ("ollama-model", "ac71e9e32c0bea919b409c5918f69ca74339854b0319c5065e4e9fb6d95c4852"),
        ("ollama-template", "3da071a01bbe5a1aa1e9766149ff67ed2b232f63d55e6ed50e3777b74536a67f"),
    ),
    "granite3.3:8b": (
        ("ollama-model", "77bcee066a76dcdd10d0d123c87e32c8ec2c74e31b6ffd87ebee49c9ac215dca"),
        ("ollama-template", "3da071a01bbe5a1aa1e9766149ff67ed2b232f63d55e6ed50e3777b74536a67f"),
    ),
    "granite-code:3b": (
        ("ollama-model", "9699e81546fad30bfcc6a005f9c30316828b444e37ece48ddab1babfb4d634c5"),
        ("ollama-template", "977871d28ce4f49cebd5558050f5b5c527a04c68c17a468682219ceda2e70c21"),
        ("ollama-params", "f1406f0e20d0eaaa1f5507a6a4c73882380596f8920a326e01c8228e9a8c4ea6"),
    ),
    "phi3.5:3.8b": (
        ("ollama-model", "b5374915da534cb93df39f03bd4f2cd5a0c533df0d5e21957dc9556c260be9eb"),
        ("ollama-template", "c608dc615584cd20d9d830363dabf8a4783ae5d34245c3d8c115edb3bc7b28e4"),
        ("ollama-params", "45ac4c662a77b82b9941f315d57f22b2dc034f1eb26eef0c381e7a5eab689c37"),
    ),
    "gpt-oss:20b": (
        ("ollama-model", "8ecb5d4ad6172c63f9cbf1a07a04e525985a8a11a6e516da02b674c4010de716"),
        ("ollama-template", "fa6710a93d78da62641e192361344be7a8c0a1c3737f139cf89f20ce1626b99c"),
        ("ollama-params", "d8ba2f9a17b3bbdeb5690efaa409b3fcb0b56296a777c7a69c78aa33bbddf182"),
    ),
    "llama3.2:3b": (
        ("ollama-model", "dde5aa3fc5ffc17176b5e8bdc82f587b24b2678c6c66101bf7da77af9f7ccdff"),
        ("ollama-template", "966de95ca8a62200913e3f8bfbf84c8494536f1b94b49166851e76644e966396"),
        ("ollama-params", "56bb8bd477a519ffa694fc449c2413c6f0e1d3b1c88fa7e3c9d88d3ae49d4dcb"),
    ),
    "llama3.2:1b": (
        # library tag llama3.2:1b, registry.ollama.ai, 2026-11-21. The tag is Q8_0.
        ("ollama-model", "74701a8c35f6c8d9a4b91f3f3497643001d63e0c7a84e085bed452548fa88d45"),
        ("ollama-template", "966de95ca8a62200913e3f8bfbf84c8494536f1b94b49166851e76644e966396"),
    ),
    "deepseek-r1:7b": (
        ("ollama-model", "96c415656d377afbff962f6cdb2394ab092ccbcbaab4b82525bc4ca800fe8a49"),
        ("ollama-template", "c5ad996bda6eed4df6e3b605a9869647624851ac248209d22fd5e2c0cc1121d3"),
        ("ollama-params", "f4d24e9138dd4603380add165d2b0d970bef471fac194b436ebd50e6147c6588"),
    ),
    "mistral:7b": (
        ("ollama-model", "f5074b1221da0f5a2910d33b642efa5b9eb58cfdddca1c79e16d7ad28aa2b31f"),
        ("ollama-template", "1ff5b64b61b9a63146475a24f70d3ca2fd6fdeec44247987163479968896fc0b"),
        ("ollama-params", "ed11eda7790d05b49395598a42b155812b17e263214292f7b87d15e14003d337"),
    ),
    "nomic-embed-text": (
        ("ollama-model", "970aa74c0a90ef7482477cf803618e776e173c007bf957f635f1015bfcfef0e6"),
        ("ollama-params", "ce4a164fc04605703b485251fe9f1a181688ba0eb6badb80cc6335c0de17ca0d"),
    ),
    "all-minilm": (
        ("ollama-model", "797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662"),
        ("ollama-params", "85011998c600549934d2b696d7f0cb5078192b56f6c954f6987bf9228870017e"),
    ),
    "ibm-granite/granite-embedding-reranker-english-r2": (
        ("model.safetensors", "e72c8f7087dbfbdbfb9d75077f7b7b05b01b459730f735b468cbde71d66090e6"),
    ),
    "BAAI/bge-reranker-v2-m3": (
        ("model.safetensors", "d9e3e081faff1eefb84019509b2f5558fd74c1a05a2c7db22f74174fcedb5286"),
    ),
    "openai/whisper-base": (
        ("model.safetensors", "07cadb9f25677c8d50df603e66a98fbd842cce45047139baeb16e6219a1e807b"),
    ),
    "granite3-guardian:2b": (
        ("ollama-model", "ded6c5f885f542875cd549c05852a23fa75060aa36772854e3a7f20d099937f7"),
        ("ollama-template", "25a6bf4e64bff8b31547c707fe7e3389cf4fea845ff12281b4a526a6dfc3e65e"),
        ("ollama-params", "ae40a217c1c4002e9358f0f6597a349acaace0cfb95dc53db7ce646d57a56271"),
    ),
    "llama3.2-vision:11b": (
        ("ollama-model", "9999d473417a8e179d993498195be5f42cab963acc75f4a6b15d981e8b68abed"),
        ("ollama-template", "715415638c9c4c0cb2b78783da041b97bd1205f8b9f9494bd7e5a850cb443602"),
        ("ollama-params", "fefc914e46e6024467471837a48a24251db2c6f3f58395943da7bf9dc6f70fb6"),
    ),
}


MODEL_META: dict[str, dict] = {
    "qwen2.5:0.5b": {
        "maker": "Alibaba Cloud",
        "hq_country": "CN",
        "licence": "Apache-2.0",
        "roles": ("task", "fast"),
        "min_memory_gb": 0.37,
    },
    "qwen2.5:1.5b": {
        "maker": "Alibaba Cloud",
        "hq_country": "CN",
        "licence": "Apache-2.0",
        "roles": ("fast", "task"),
        "min_memory_gb": 0.92,
    },
    "qwen2.5:3b": {
        "maker": "Alibaba Cloud",
        "hq_country": "CN",
        "licence": "Qwen Research License",
        "non_commercial": True,
        "roles": ("fast", "main"),
        "min_memory_gb": 1.80,
    },
    "qwen2.5:7b": {
        "maker": "Alibaba Cloud",
        "hq_country": "CN",
        "licence": "Apache-2.0",
        "roles": ("main", "code"),
        "min_memory_gb": 4.36,
    },
    "qwen3:8b": {
        "maker": "Alibaba Cloud",
        "hq_country": "CN",
        "licence": "Apache-2.0",
        "roles": ("main",),
        "min_memory_gb": 4.87,
    },
    "qwen2.5:14b": {
        "maker": "Alibaba Cloud",
        "hq_country": "CN",
        "licence": "Apache-2.0",
        "roles": ("main",),
        "min_memory_gb": 8.37,
    },
    "qwen2.5:32b": {
        "maker": "Alibaba Cloud",
        "hq_country": "CN",
        "licence": "Apache-2.0",
        "roles": ("main",),
        "min_memory_gb": 18.49,
    },
    "qwen2.5:72b": {
        "maker": "Alibaba Cloud",
        "hq_country": "CN",
        "licence": "Qwen License",
        "roles": ("main",),
        "min_memory_gb": 44.16,
    },
    "llama3.1:8b": {
        "maker": "Meta",
        "hq_country": "US",
        "licence": "Llama 3.1 Community License",
        "roles": ("main", "code"),
        "min_memory_gb": 4.58,
    },
    "llama3.1:70b": {
        "maker": "Meta",
        "hq_country": "US",
        "licence": "Llama 3.1 Community License",
        "roles": ("main",),
        "min_memory_gb": 39.60,
    },
    "qwen2.5vl:7b": {
        "maker": "Alibaba Cloud",
        "hq_country": "CN",
        "licence": "Apache-2.0",
        "roles": ("vision", "main"),
        "min_memory_gb": 5.56,
    },
    "gemma2:2b": {
        "maker": "Google",
        "hq_country": "US",
        "licence": "Gemma",
        "roles": ("fast", "task", "help"),
        "min_memory_gb": 1.52,
        "revision": "",
    },
    "granite3.1-moe:1b": {
        "maker": "IBM",
        "hq_country": "US",
        "licence": "Apache-2.0",
        "roles": ("main", "fast"),
        "min_memory_gb": 1.32,
        "ollama_quant": "Q8_0",
    },
    "granite3.3:2b": {
        "maker": "IBM",
        "hq_country": "US",
        "licence": "Apache-2.0",
        "roles": ("fast", "task"),
        "min_memory_gb": 1.44,
    },
    "granite3.3:8b": {
        "maker": "IBM",
        "hq_country": "US",
        "licence": "Apache-2.0",
        "roles": ("main",),
        "min_memory_gb": 4.60,
    },
    "granite-code:3b": {
        "maker": "IBM",
        "hq_country": "US",
        "licence": "Apache-2.0",
        "roles": ("code",),
        "min_memory_gb": 1.86,
    },
    "phi3.5:3.8b": {
        "maker": "Microsoft",
        "hq_country": "US",
        "licence": "MIT",
        "roles": ("fast", "help"),
        "min_memory_gb": 2.03,
    },
    "gpt-oss:20b": {
        "maker": "OpenAI",
        "hq_country": "US",
        "licence": "Apache-2.0",
        "roles": ("main", "code"),
        "min_memory_gb": 12.85,
    },
    "llama3.2:3b": {
        "maker": "Meta",
        "hq_country": "US",
        "licence": "Llama 3.2 Community License",
        "roles": ("fast", "main"),
        "min_memory_gb": 1.88,
    },
    "llama3.2:1b": {
        "maker": "Meta",
        "hq_country": "US",
        "licence": "Llama 3.2 Community License",
        "roles": ("main", "fast"),
        "min_memory_gb": 1.23,
        "ollama_quant": "Q8_0",
    },
    "deepseek-r1:7b": {
        "maker": "DeepSeek",
        "hq_country": "CN",
        "licence": "MIT",
        "roles": ("main", "code"),
        "min_memory_gb": 4.36,
    },
    "mistral:7b": {
        "maker": "Mistral AI",
        "hq_country": "FR",
        "licence": "Apache-2.0",
        "roles": ("main",),
        "min_memory_gb": 4.07,
    },
    "nomic-embed-text": {
        "maker": "Nomic AI",
        "hq_country": "US",
        "licence": "Apache-2.0",
        "roles": ("embed",),
        "min_memory_gb": 0.26,
    },
    "all-minilm": {
        "maker": "UKP Lab",
        "hq_country": "DE",
        "licence": "Apache-2.0",
        "roles": ("embed",),
        "min_memory_gb": 0.05,
    },
    "ibm-granite/granite-embedding-reranker-english-r2": {
        "maker": "IBM",
        "hq_country": "US",
        "licence": "Apache-2.0",
        "roles": ("rerank",),
        "min_memory_gb": 0.56,
        "revision": "d09d3d6971b689bf9c23839e45a470874d46e13a",
    },
    "BAAI/bge-reranker-v2-m3": {
        "maker": "Beijing Academy of Artificial Intelligence",
        "hq_country": "CN",
        "licence": "Apache-2.0",
        "roles": ("rerank",),
        "min_memory_gb": 2.12,
        "revision": "953dc6f6f85a1b2dbfca4c34a2796e7dde08d41e",
    },
    "openai/whisper-base": {
        "maker": "OpenAI",
        "hq_country": "US",
        "licence": "Apache-2.0",
        "license_note": "The published weights are Apache-2.0. The Whisper code is MIT.",
        "roles": ("speech",),
        "min_memory_gb": 0.27,
        "revision": "e37978b90ca9030d5170a5c07aadb050351a65bb",
    },
    "granite3-guardian:2b": {
        "maker": "IBM",
        "hq_country": "US",
        "licence": "Apache-2.0",
        "roles": ("guard",),
        "min_memory_gb": 2.51,
    },
    "llama3.2-vision:11b": {
        "maker": "Meta",
        "hq_country": "US",
        "licence": "Llama 3.2 Community License",
        "license_note": (
            "Llama 3.2 Acceptable Use Policy: the section 1(a) rights for multimodal models "
            "are not granted to an individual domiciled in, or a company with its principal "
            "place of business in, the European Union. That limit does not apply to an end "
            "user of a product that already includes the model."
        ),
        "roles": ("vision",),
        "min_memory_gb": 7.28,
    },
}
