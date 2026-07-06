"""
This script provides an exmaple to wrap UER-py for classification.
"""
import random
import argparse
import torch
import torch.nn as nn
import torch.optim as optim
from gensim.models import Word2Vec

from uer.layers import *
from uer.encoders import *
from uer.utils.vocab import Vocab
from uer.utils.constants import *
from uer.utils import *
from uer.utils.optimizers import *
from uer.utils.config import load_hyperparam
from uer.utils.seed import set_seed
from uer.model_saver import save_model
from uer.opts import finetune_opts
import tqdm
import numpy as np
from torchsummary import summary
from figure import *
import torch.nn.functional as F

accs = []

class RNN(nn.Module):
    def __init__(self, args):
        super(RNN, self).__init__()
        self.dropout = nn.Dropout(0.2)
        # self.emb = nn.Embedding(512, args.magic_x, padding_idx=0)
        self.emb = nn.Linear(args.word2vec_dim, args.magic_x)
        self.lstm = nn.LSTM(args.magic_x, args.magic_x, bidirectional=True, batch_first=True)
        self.fc1 = nn.Linear(args.magic_x * 2, args.magic_x * 2)
        self.fc2 = nn.Linear(args.magic_x * 2, args.labels_num)
        self.softmax = nn.Softmax(dim=1)
        self.log_softmax = nn.LogSoftmax(dim=1)

    def forward(self, x):
        embed = torch.tanh(self.emb(x))
        out, _ = self.lstm(embed)
        hidden = out[:, -1, :]
        
        x = F.relu(self.fc1(hidden))
        x = self.fc2(x)
        return self.softmax(x), self.log_softmax(x)

class Classifier(nn.Module):
    def __init__(self, args):
        super(Classifier, self).__init__()
        self.embedding = str2embedding[args.embedding](args, len(args.tokenizer.vocab))
        self.encoder = str2encoder[args.encoder](args)
        self.labels_num = args.labels_num
        self.pooling = args.pooling
        self.soft_targets = args.soft_targets
        self.soft_alpha = args.soft_alpha
        print("hidden_size"+str(args.hidden_size))
        self.output_layer_1 = nn.Linear(args.hidden_size, args.hidden_size)
        self.output_layer_2 = nn.Linear(args.hidden_size, self.labels_num)

    def forward(self, src, tgt, seg, soft_tgt=None):
        """
        Args:
            src: [batch_size x seq_length]
            tgt: [batch_size]
            seg: [batch_size x seq_length]
        """
        # Embedding.
        emb = self.embedding(src, seg)
        # Encoder.
        output = self.encoder(emb, seg)
        temp_output = output
        # Target.
        if self.pooling == "mean":
            output = torch.mean(output, dim=1)
        elif self.pooling == "max":
            output = torch.max(output, dim=1)[0]
        elif self.pooling == "last":
            output = output[:, -1, :]
        else:
            output = output[:, 0, :]
        output = torch.tanh(self.output_layer_1(output))
        logits = self.output_layer_2(output)
        if tgt is not None:
            if self.soft_targets and soft_tgt is not None:
                loss = self.soft_alpha * nn.MSELoss()(logits, soft_tgt) + \
                       (1 - self.soft_alpha) * nn.NLLLoss()(nn.LogSoftmax(dim=-1)(logits), tgt.view(-1))
            else:
                loss = nn.NLLLoss()(nn.LogSoftmax(dim=-1)(logits), tgt.view(-1))
            return loss, nn.Softmax(dim=-1)(logits)
        else:
            return None, logits
            # return temp_output, logits-


def count_labels_num(path):
    labels_set, columns = set(), {}
    with open(path, mode="r", encoding="utf-8") as f:
        for line_id, line in enumerate(f):
            if line_id == 0:
                for i, column_name in enumerate(line.strip().split("\t")):
                    columns[column_name] = i
                continue
            line = line.strip().split("\t")
            label = int(line[columns["label"]])
            labels_set.add(label)
    return len(labels_set)


def load_or_initialize_parameters(args, model):
    if args.pretrained_model_path is not None:
        # Initialize with pretrained model.
        model.load_state_dict(torch.load(args.pretrained_model_path,
                                         map_location={'cuda:1': 'cuda:0', 'cuda:2': 'cuda:0', 'cuda:3': 'cuda:0'}),
                              strict=False)
    else:
        # Initialize with normal distribution.
        for n, p in list(model.named_parameters()):
            if "gamma" not in n and "beta" not in n:
                p.data.normal_(0, 0.02)


def build_optimizer(args, model):
    param_optimizer = list(model.named_parameters())
    no_decay = ['bias', 'gamma', 'beta']
    optimizer_grouped_parameters = [
        {'params': [p for n, p in param_optimizer if not any(nd in n for nd in no_decay)], 'weight_decay_rate': 0.01},
        {'params': [p for n, p in param_optimizer if any(nd in n for nd in no_decay)], 'weight_decay_rate': 0.0}
    ]
    if args.optimizer in ["adamw"]:
        optimizer = str2optimizer[args.optimizer](optimizer_grouped_parameters, lr=args.learning_rate,
                                                  correct_bias=False)
    else:
        optimizer = str2optimizer[args.optimizer](optimizer_grouped_parameters, lr=args.learning_rate,
                                                  scale_parameter=False, relative_step=False)
    if args.scheduler in ["constant"]:
        scheduler = str2scheduler[args.scheduler](optimizer)
    elif args.scheduler in ["constant_with_warmup"]:
        scheduler = str2scheduler[args.scheduler](optimizer, args.train_steps * args.warmup)
    else:
        scheduler = str2scheduler[args.scheduler](optimizer, args.train_steps * args.warmup, args.train_steps)
    return optimizer, scheduler


def batch_loader(batch_size, src, tgt, seg, soft_tgt=None):
    instances_num = src.size()[0]
    for i in range(instances_num // batch_size):
        src_batch = src[i * batch_size: (i + 1) * batch_size, :]
        tgt_batch = tgt[i * batch_size: (i + 1) * batch_size]
        seg_batch = seg[i * batch_size: (i + 1) * batch_size, :]
        if soft_tgt is not None:
            soft_tgt_batch = soft_tgt[i * batch_size: (i + 1) * batch_size, :]
            yield src_batch, tgt_batch, seg_batch, soft_tgt_batch
        else:
            yield src_batch, tgt_batch, seg_batch, None
    if instances_num > instances_num // batch_size * batch_size:
        src_batch = src[instances_num // batch_size * batch_size:, :]
        tgt_batch = tgt[instances_num // batch_size * batch_size:]
        seg_batch = seg[instances_num // batch_size * batch_size:, :]
        if soft_tgt is not None:
            soft_tgt_batch = soft_tgt[instances_num // batch_size * batch_size:, :]
            yield src_batch, tgt_batch, seg_batch, soft_tgt_batch
        else:
            yield src_batch, tgt_batch, seg_batch, None


def read_dataset(args, path):
    dataset, columns = [], {}
    with open(path, mode="r", encoding="utf-8") as f:
        for line_id, line in enumerate(f):
            if line_id == 0:
                for i, column_name in enumerate(line.strip().split("\t")):
                    columns[column_name] = i
                continue
            line = line[:-1].split("\t")
            tgt = int(line[columns["label"]])
            if args.soft_targets and "logits" in columns.keys():
                soft_tgt = [float(value) for value in line[columns["logits"]].split(" ")]
            if "text_b" not in columns:  # Sentence classification.
                text_a = line[columns["text_a"]]
                src = args.tokenizer.convert_tokens_to_ids([CLS_TOKEN] + args.tokenizer.tokenize(text_a))
                seg = [1] * len(src)
            else:  # Sentence-pair classification.
                text_a, text_b = line[columns["text_a"]], line[columns["text_b"]]
                src_a = args.tokenizer.convert_tokens_to_ids(
                    [CLS_TOKEN] + args.tokenizer.tokenize(text_a) + [SEP_TOKEN])
                src_b = args.tokenizer.convert_tokens_to_ids(args.tokenizer.tokenize(text_b) + [SEP_TOKEN])
                src = src_a + src_b
                seg = [1] * len(src_a) + [2] * len(src_b)

            if len(src) > args.seq_length:
                src = src[: args.seq_length]
                seg = seg[: args.seq_length]
            while len(src) < args.seq_length:
                src.append(0)
                seg.append(0)
            if args.soft_targets and "logits" in columns.keys():
                dataset.append((src, tgt, seg, soft_tgt))
            else:
                dataset.append((src, tgt, seg))

    return dataset




def evaluate(args, model,dataset, soft_tg=True,print_confusion_matrix=False,embedding_matrix=None):
    src = torch.LongTensor([sample[0] for sample in dataset])
    tgt = torch.LongTensor([sample[1] for sample in dataset])
    seg = torch.LongTensor([sample[2] for sample in dataset])

    batch_size = args.batch_size

    correct = 0
    # Confusion matrix.
    confusion = torch.zeros(args.labels_num, args.labels_num, dtype=torch.long)

    model.eval()

    # 用于保存模型输出的 soft targets
    soft_targets = []

    for i, (src_batch, tgt_batch, seg_batch, _) in enumerate(batch_loader(batch_size, src, tgt, seg)):
        src_batch = src_batch.to(args.device)
        tgt_batch = tgt_batch.to(args.device)
        seg_batch = seg_batch.to(args.device)

        with torch.no_grad():
            if soft_tg:
                _, logits = model(src_batch, tgt_batch, seg_batch)
            else:
                _, logits = model(tokens_to_word2vec(src_batch,args.seq_length,embedding_matrix))

        # 存储 soft targets（logits 或 softmax 输出）
        if soft_tg:
            soft_targets.append(logits.detach().cpu())  # Detach to avoid keeping the computation graph

        pred = torch.argmax(nn.Softmax(dim=1)(logits), dim=1)
        gold = tgt_batch

        # 更新混淆矩阵
        for j in range(pred.size()[0]):
            confusion[pred[j], gold[j]] += 1
        correct += torch.sum(pred == gold).item()

    # 将 soft_targets 列表转为一个 tensor
    if soft_tg:
        soft_targets = torch.cat(soft_targets, dim=0)

    if print_confusion_matrix:
        print("Confusion matrix:",flush=True)
        print(confusion,flush=True)
        cf_array = confusion.numpy()
        with open("./result", 'w') as f:
            for cf_a in cf_array:
                f.write(str(cf_a) + '\n')
        print("Report precision, recall, and f1:",flush=True)
        eps = 1e-9
        for i in range(confusion.size()[0]):
            p = confusion[i, i].item() / (confusion[i, :].sum().item() + eps)
            r = confusion[i, i].item() / (confusion[:, i].sum().item() + eps)
            if (p + r) == 0:
                f1 = 0
            else:
                f1 = 2 * p * r / (p + r)
            print("Label {}: {:.3f}, {:.3f}, {:.3f}".format(i, p, r, f1),flush=True)
        acc = correct / len(dataset)
        accs.append(acc)
        print("Acc. (Correct/Total): {:.4f} ({}/{}) ".format(correct / len(dataset), correct, len(dataset)),flush=True)

    # 返回准确率，混淆矩阵和 soft_targets
    return soft_targets

def load_embedding_matrix(word2vec_model,word2vec_dim):
    """预加载所有词向量到内存中"""
    
    # 1. 确定最大的token ID
    max_token_id = max(word2vec_model.wv.key_to_index.keys()) if word2vec_model.wv.key_to_index else 0
    # 解释：获取模型中所有token ID的最大值，如果模型为空则设为0
    
    # 2. 创建嵌入矩阵（max_token_id + 2 的大小）
    embedding_matrix = np.zeros((max_token_id + 2, word2vec_dim))  # +2 为了安全
    # 解释：创建一个形状为 (最大tokenID+2, 词向量维度) 的零矩阵
    # 例如：最大token ID=1000，词向量维度=16 → 矩阵形状为 (1002, 16)
    
    # 3. 填充嵌入矩阵
    for token_id in range(max_token_id + 1):  # 遍历所有可能的token ID
        if token_id in word2vec_model.wv:  # 如果这个token在模型中存在
            embedding_matrix[token_id] = word2vec_model.wv[token_id]  # 复制词向量
    
    return embedding_matrix

def tokens_to_word2vec(batch_tokens, max_seq_len,embedding_matrix):
    """
    使用批量化查找的Word2Vec向量转换
    Args:
        batch_tokens: (batch_size, seq_len) 的 token IDs
        max_seq_len: 序列的最大长度（用于 padding）
        word2vec_dim: 词向量维度
    Returns:
        batch_embeddings: (batch_size, seq_len, embedding_dim) 的 Word2Vec 向量
    """
    
    # 加载Word2Vec模型和嵌入矩阵
    word2vec_model = embedding_matrix
    
    # 将嵌入矩阵转换为PyTorch张量并移动到相同设备
    embedding_matrix = torch.FloatTensor(embedding_matrix).to(batch_tokens.device)
    # 批量化查找 - 这是关键！
    embeddings = embedding_matrix[batch_tokens]  # (batch_size, seq_len, embedding_dim)
    
    # 处理序列长度
    current_seq_len = embeddings.shape[1]
    if current_seq_len < max_seq_len:
        # 在序列维度进行padding
        pad_size = max_seq_len - current_seq_len
        padding = torch.zeros(embeddings.shape[0], pad_size, embeddings.shape[2], 
                             device=embeddings.device)
        embeddings = torch.cat([embeddings, padding], dim=1)
    elif current_seq_len > max_seq_len:
        # 截断过长的序列
        embeddings = embeddings[:, :max_seq_len, :]
    
    
    return embeddings


def main():
    parser = argparse.ArgumentParser(formatter_class=argparse.ArgumentDefaultsHelpFormatter)

    finetune_opts(parser)

    # parser.add_argument("--pooling", choices=["mean", "max", "first", "last"], default="first",
    #                     help="Pooling type.")

    parser.add_argument("--tokenizer", choices=["bert", "char", "space"], default="bert",
                        help="Specify the tokenizer."
                             "Original Google BERT uses bert tokenizer on Chinese corpus."
                             "Char tokenizer segments sentences into characters."
                             "Space tokenizer segments sentences into words according to space."
                        )

    parser.add_argument("--soft_targets", action='store_true',
                        help="Train model with logits.")
    parser.add_argument("--vocab_path", default=None, type=str)
    # parser.add_argument("--spm_model_path",default=None, type=str)
    parser.add_argument("--fp16", action='store_true')
    parser.add_argument("--fp16_opt_level", type=str, default="O1")
    parser.add_argument("--soft_alpha", type=float, default=0.5,
                        help="Weight of the soft targets loss.")
    parser.add_argument("--magic_x", type=int, required=True,
                        help="Dimension for the RNN model.")
    parser.add_argument("--word2vec_dim", type=int, required=True,
                        help="Dimension for Word2Vec embeddings.")
    parser.add_argument("--output_dir", type=str, required=True,
                        help="Output directory for saving models and logs.")

    args = parser.parse_args()

    # Load the hyperparameters from the config file.
    args = load_hyperparam(args)

    set_seed(args.seed)

    # Count the number of labels.
    args.labels_num = count_labels_num(args.train_path)

    # Build tokenizer.
    args.tokenizer = str2tokenizer[args.tokenizer](args)

    # Build classification model.
    model = Classifier(args)

    # Load or initialize parameters.
    load_or_initialize_parameters(args, model)

    args.device = torch.device("cuda:0" if torch.cuda.is_available() else "cpu")
    if torch.cuda.device_count() > 1:
        print("{} GPUs are available. Let's use them.".format(torch.cuda.device_count()),flush=True)
        model = torch.nn.DataParallel(model)
    model = model.to(args.device)

    args.model = model
    
    # Training phase.
    trainset = read_dataset(args, args.train_path)
    random.shuffle(trainset)
    instances_num = len(trainset)
    batch_size = args.batch_size

    src = torch.LongTensor([example[0] for example in trainset])
    tgt = torch.LongTensor([example[1] for example in trainset])
    seg = torch.LongTensor([example[2] for example in trainset])

    args.train_steps = int(instances_num * args.epochs_num / batch_size) + 1

    soft_tgt = []

    with torch.no_grad():
        soft_tgt = evaluate(args,model,read_dataset(args, args.train_path),print_confusion_matrix=True)

    print("Batch size: ", batch_size)
    print("The number of training instances:", instances_num)

    student = RNN(args).to(args.device)

    total_loss, result, best_result = 0.0, 0.0, 0.0

    print("Start training.")

    opt = optim.Adam(student.parameters(), lr=0.002)
    ce_loss = nn.NLLLoss()
    mse_loss = nn.MSELoss()
    x = 0
    embedding_matrix = load_embedding_matrix(Word2Vec.load("custom_word2vec_"+str(args.word2vec_dim)+".model"),args.word2vec_dim)
    for epoch in tqdm.tqdm(range(1, args.epochs_num + 1)):
        x = x+1
        print("第"+str(x)+"轮:")
        losses, accuracy = [], []
        student.train()
        for i, (src_batch, tgt_batch, seg_batch, soft_tgt_batch) in enumerate(batch_loader(batch_size, src, tgt, seg, soft_tgt)):
            src_batch = src_batch.to(args.device)
            src_batch = tokens_to_word2vec(src_batch,args.seq_length,embedding_matrix).to(args.device)
            tgt_batch = tgt_batch.to(args.device)
            soft_tgt_batch = soft_tgt_batch.to(args.device)
            # seg_batch = seg_batch.to(args.device)
            student.zero_grad()
            py1, py2 = student(src_batch)
            loss = 0.5 * ce_loss(py2, tgt_batch) + (1 - 0.5) * mse_loss(py1, soft_tgt_batch)  # in paper, only mse is used
            loss.backward()
            opt.step()
            losses.append(loss.item())
        print("测试集上：")
        evaluate(args,student,read_dataset(args, args.test_path),soft_tg=False,print_confusion_matrix=True,embedding_matrix=embedding_matrix)
        
        torch.save(student, args.output_dir+'/student_dim_'+str(args.magic_x)+'_word2vec_'+str(args.word2vec_dim)+'_epoch_' +str(x)+'.bin')
    paint(accs,args.epochs_num,args.output_dir)


if __name__ == "__main__":
    main()
